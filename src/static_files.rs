use std::{
    borrow::Borrow,
    collections::HashMap,
    ffi::OsStr,
    fs::{File, Metadata},
    hash::{Hash, Hasher},
    io,
    ops::Range,
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use thiserror::Error;
use tokio::sync::watch;

use crate::config::{Config, SiteConfig};

#[derive(Debug, Error)]
pub enum StaticError {
    #[error("invalid static path")]
    BadRequest,
    #[error("static file not found")]
    NotFound,
    #[error("static path is forbidden")]
    Forbidden,
    #[error("static file I/O failed: {0}")]
    Io(#[from] io::Error),
}

impl StaticError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::BadRequest => "invalid path\n",
            Self::NotFound => "not found\n",
            Self::Forbidden => "invalid path\n",
            Self::Io(_) => "could not read file\n",
        }
    }
}

#[cfg(unix)]
const MAX_CACHED_BODY: usize = 128 * 1024;
const GLOBAL_CACHED_BODY_BUDGET: usize = 64 * 1024 * 1024;

pub struct CachedFile {
    pub(crate) file: Option<Arc<File>>,
    pub(crate) body: Option<Bytes>,
    pub relative: PathBuf,
    pub length: u64,
    pub content_type: HeaderValue,
    etag: HeaderValue,
    last_modified: Option<HeaderValue>,
    identity: FileIdentity,
    modified: Option<SystemTime>,
    pub(crate) redirect: Option<HeaderValue>,
    cache_key: Option<CacheKey>,
    pub(crate) response_header_prefix: Bytes,
    opened_at: Instant,
}

#[derive(PartialEq, Eq, Default)]
struct FileIdentity {
    length: u64,
    modified: Option<Duration>,
    #[cfg(unix)]
    inode: (u64, u64, i64, i64),
}

impl From<&Metadata> for FileIdentity {
    fn from(metadata: &Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            length: metadata.len(),
            modified: metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok()),
            #[cfg(unix)]
            inode: (
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ),
        }
    }
}

pub(crate) enum FileReply {
    Full,
    Partial(Range<u64>),
    Status(StatusCode),
}

pub(crate) const REQUEST_CONDITIONS: [HeaderName; 6] = [
    header::IF_MATCH,
    header::IF_UNMODIFIED_SINCE,
    header::IF_NONE_MATCH,
    header::IF_MODIFIED_SINCE,
    header::IF_RANGE,
    header::RANGE,
];

impl CachedFile {
    pub(crate) fn redirect_location(&self) -> Option<&str> {
        self.redirect.as_ref().and_then(|value| value.to_str().ok())
    }

    pub(crate) fn redirect_location_with(
        &self,
        stripped_prefix: Option<&str>,
        query: Option<&str>,
    ) -> Option<String> {
        let base = self.redirect_location()?;
        let mut location = String::with_capacity(
            stripped_prefix.map_or(0, str::len) + base.len() + query.map_or(0, |q| q.len() + 1),
        );
        if let Some(prefix) = stripped_prefix {
            let trimmed = prefix.trim_matches('/');
            if !trimmed.is_empty() && !trimmed.bytes().any(|b| matches!(b, b'\r' | b'\n')) {
                location.push('/');
                location.push_str(trimmed);
            }
        }
        location.push_str(base);
        if let Some(q) = query
            && !q.is_empty()
            && !q.bytes().any(|b| matches!(b, b'\r' | b'\n'))
        {
            location.push('?');
            location.push_str(q);
        }
        Some(location)
    }

    pub(crate) fn matches_metadata(&self, metadata: &Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.nlink() == 0 {
                return false;
            }
        }
        FileIdentity::from(metadata) == self.identity
    }

    pub(crate) fn evaluate(&self, headers: &HeaderMap, head: bool) -> FileReply {
        if self.redirect.is_some() {
            return FileReply::Status(StatusCode::MOVED_PERMANENTLY);
        }
        if headers.contains_key(header::IF_MATCH) {
            if !headers
                .get_all(header::IF_MATCH)
                .iter()
                .any(|value| etag_matches(value, &self.etag, false))
            {
                return FileReply::Status(StatusCode::PRECONDITION_FAILED);
            }
        } else if self
            .date_test(headers, header::IF_UNMODIFIED_SINCE)
            .is_some_and(|unchanged| !unchanged)
        {
            return FileReply::Status(StatusCode::PRECONDITION_FAILED);
        }
        if headers.contains_key(header::IF_NONE_MATCH) {
            if headers
                .get_all(header::IF_NONE_MATCH)
                .iter()
                .any(|value| etag_matches(value, &self.etag, true))
            {
                return FileReply::Status(StatusCode::NOT_MODIFIED);
            }
        } else if self.date_test(headers, header::IF_MODIFIED_SINCE) == Some(true) {
            return FileReply::Status(StatusCode::NOT_MODIFIED);
        }
        if !head {
            let mut ranges = headers.get_all(header::RANGE).iter();
            if let Some(first) = ranges.next()
                && ranges.next().is_none()
                && let Ok(range) = first.to_str()
            {
                if let Some(value) = headers.get(header::IF_RANGE) {
                    let matches = value == self.etag
                        || self
                            .last_modified
                            .as_ref()
                            .is_some_and(|date| value == date);
                    if !matches {
                        return FileReply::Full;
                    }
                }
                if let Some(reply) = single_range(range, self.length) {
                    return reply;
                }
            }
        }
        FileReply::Full
    }

    fn date_test(&self, headers: &HeaderMap, name: HeaderName) -> Option<bool> {
        let date = httpdate::parse_http_date(headers.get(name)?.to_str().ok()?).ok()?;
        let modified = self.modified?;
        Some(modified <= date)
    }

    pub(crate) fn response_headers(&self, extra: &HeaderMap, reply: &FileReply) -> HeaderMap {
        self.response_headers_for_request(extra, reply, None, None)
    }

    pub(crate) fn response_headers_for_request(
        &self,
        extra: &HeaderMap,
        reply: &FileReply,
        stripped_prefix: Option<&str>,
        query: Option<&str>,
    ) -> HeaderMap {
        let mut headers = extra.clone();
        headers.remove(header::TRANSFER_ENCODING);
        headers.remove(header::CONNECTION);
        headers.remove(header::CONTENT_LENGTH);
        headers.remove(header::CONTENT_RANGE);
        headers.remove(header::LAST_MODIFIED);
        if let Some(location) = &self.redirect {
            headers.remove(header::ETAG);
            headers.remove(header::ACCEPT_RANGES);
            headers.remove(header::CONTENT_TYPE);
            let value = if stripped_prefix.is_some() || query.is_some() {
                self.redirect_location_with(stripped_prefix, query)
                    .and_then(|s| HeaderValue::from_str(&s).ok())
                    .unwrap_or_else(|| location.clone())
            } else {
                location.clone()
            };
            headers.insert(header::LOCATION, value);
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
            return headers;
        }
        headers.insert(header::ETAG, self.etag.clone());
        if let Some(date) = &self.last_modified {
            headers.insert(header::LAST_MODIFIED, date.clone());
        }
        headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        match reply {
            FileReply::Full | FileReply::Partial(_) => {
                headers
                    .entry(header::CONTENT_TYPE)
                    .or_insert_with(|| self.content_type.clone());
                let len = if let FileReply::Partial(range) = reply {
                    headers.insert(
                        header::CONTENT_RANGE,
                        content_range(format!(
                            "bytes {}-{}/{}",
                            range.start,
                            range.end - 1,
                            self.length
                        )),
                    );
                    range.end - range.start
                } else {
                    self.length
                };
                headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
            }
            FileReply::Status(status) => {
                if *status != StatusCode::NOT_MODIFIED {
                    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
                }
                if *status == StatusCode::RANGE_NOT_SATISFIABLE {
                    headers.insert(
                        header::CONTENT_RANGE,
                        content_range(format!("bytes */{}", self.length)),
                    );
                }
            }
        }
        headers
    }
}

impl FileReply {
    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Self::Full => StatusCode::OK,
            Self::Partial(_) => StatusCode::PARTIAL_CONTENT,
            Self::Status(status) => *status,
        }
    }
}

fn content_range(value: String) -> HeaderValue {
    HeaderValue::from_str(&value).expect("valid content range")
}

fn etag_matches(value: &HeaderValue, etag: &HeaderValue, weak: bool) -> bool {
    let Ok(values) = value.to_str() else {
        return false;
    };
    let Ok(tag) = etag.to_str() else { return false };
    let trimmed = values.trim();
    if trimmed == "*" {
        return true;
    }
    let bytes = trimmed.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t' | b',') {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let is_weak = if bytes.get(index..index + 2) == Some(b"W/") {
            index += 2;
            true
        } else {
            false
        };
        if bytes.get(index) != Some(&b'"') {
            return false;
        }
        let start = index;
        index += 1;
        while index < bytes.len() && bytes[index] != b'"' {
            index += 1;
        }
        if index >= bytes.len() {
            return false;
        }
        index += 1;
        let candidate = &trimmed[start..index];
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        if index < bytes.len() {
            if bytes[index] != b',' {
                return false;
            }
            index += 1;
        }
        if candidate == tag && (!is_weak || weak) {
            return true;
        }
    }
    false
}

fn single_range(value: &str, length: u64) -> Option<FileReply> {
    let (unit, value) = value.split_once('=')?;
    if !unit.trim().eq_ignore_ascii_case("bytes") || value.contains(',') {
        return None;
    }
    let (first, last) = value.trim().split_once('-')?;
    let unsatisfiable = Some(FileReply::Status(StatusCode::RANGE_NOT_SATISFIABLE));
    let (start, end) = if first.is_empty() {
        if !is_digits(last) {
            return None;
        }
        let suffix = last.parse::<u64>().unwrap_or(u64::MAX);
        if suffix == 0 || length == 0 {
            return unsatisfiable;
        }
        (length.saturating_sub(suffix), length)
    } else {
        if !is_digits(first) {
            return None;
        }
        if !last.is_empty() {
            if !is_digits(last) {
                return None;
            }
            if cmp_decimal_digits(last, first).is_lt() {
                return None;
            }
        }
        let Ok(start) = first.parse::<u64>() else {
            return unsatisfiable;
        };
        if start >= length {
            return unsatisfiable;
        }
        let inclusive = if last.is_empty() {
            u64::MAX
        } else {
            last.parse::<u64>().unwrap_or(u64::MAX)
        };
        (start, inclusive.saturating_add(1).min(length))
    };
    Some(FileReply::Partial(start..end))
}

fn is_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn cmp_decimal_digits(a: &str, b: &str) -> std::cmp::Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn validators(identity: &FileIdentity) -> (HeaderValue, Option<HeaderValue>, Option<SystemTime>) {
    let stamp = identity.modified.map_or(0, |time| time.as_nanos());
    #[cfg(unix)]
    let inode = {
        let (device, inode, seconds, nanos) = identity.inode;
        format!("{device:x}-{inode:x}-{seconds:x}-{nanos:x}")
    };
    #[cfg(not(unix))]
    let inode = String::new();
    let etag = HeaderValue::from_str(&format!("\"{inode}-{stamp:x}-{:x}\"", identity.length))
        .expect("valid etag");
    let modified = identity
        .modified
        .filter(|time| time.as_secs() < 253402300800)
        .and_then(|time| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(time.as_secs())));
    let last_modified = modified.map(|time| {
        HeaderValue::from_str(&httpdate::fmt_http_date(time)).expect("valid HTTP date")
    });
    (etag, last_modified, modified)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    path: PathBuf,
    trailing_slash: bool,
}

trait CacheKeyLookup {
    fn key_parts(&self) -> (&Path, bool);
}

impl CacheKeyLookup for CacheKey {
    fn key_parts(&self) -> (&Path, bool) {
        (&self.path, self.trailing_slash)
    }
}

struct CacheKeyRef<'a> {
    path: &'a Path,
    trailing_slash: bool,
}

impl CacheKeyLookup for CacheKeyRef<'_> {
    fn key_parts(&self) -> (&Path, bool) {
        (self.path, self.trailing_slash)
    }
}

impl<'a> Borrow<dyn CacheKeyLookup + 'a> for CacheKey {
    fn borrow(&self) -> &(dyn CacheKeyLookup + 'a) {
        self
    }
}

impl PartialEq for dyn CacheKeyLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for dyn CacheKeyLookup + '_ {}

impl Hash for dyn CacheKeyLookup + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let (path, trailing_slash) = self.key_parts();
        path.hash(state);
        trailing_slash.hash(state);
    }
}

struct CacheSlot {
    key: CacheKey,
    value: Arc<CachedFile>,
    visited: AtomicBool,
}

struct Cache {
    entries: HashMap<CacheKey, usize>,
    slots: Vec<Option<CacheSlot>>,
    free: Vec<usize>,
    hand: usize,
    open_fds: usize,
    global_fds: Arc<AtomicUsize>,
    global_fd_limit: usize,
    cached_body_bytes: usize,
    global_body_bytes: Arc<AtomicUsize>,
    global_body_limit: usize,
}

impl Drop for Cache {
    fn drop(&mut self) {
        if self.open_fds > 0 {
            self.global_fds.fetch_sub(self.open_fds, Ordering::AcqRel);
            self.open_fds = 0;
        }
        if self.cached_body_bytes > 0 {
            self.global_body_bytes
                .fetch_sub(self.cached_body_bytes, Ordering::AcqRel);
            self.cached_body_bytes = 0;
        }
    }
}

fn global_cached_fds() -> Arc<AtomicUsize> {
    static GLOBAL_FDS: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
    GLOBAL_FDS
        .get_or_init(|| Arc::new(AtomicUsize::new(0)))
        .clone()
}

fn global_cached_body_bytes() -> Arc<AtomicUsize> {
    static GLOBAL_BODY_BYTES: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
    GLOBAL_BODY_BYTES
        .get_or_init(|| Arc::new(AtomicUsize::new(0)))
        .clone()
}

fn try_acquire_global_fd(counter: &AtomicUsize, limit: usize) -> bool {
    if limit == 0 {
        return false;
    }
    let mut cur = counter.load(Ordering::Relaxed);
    while cur < limit {
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(next) => cur = next,
        }
    }
    false
}

fn try_acquire_global_bytes(counter: &AtomicUsize, amount: usize, limit: usize) -> bool {
    if amount == 0 {
        return true;
    }
    if amount > limit {
        return false;
    }
    let mut cur = counter.load(Ordering::Relaxed);
    while cur.saturating_add(amount) <= limit {
        match counter.compare_exchange_weak(cur, cur + amount, Ordering::AcqRel, Ordering::Relaxed)
        {
            Ok(_) => return true,
            Err(next) => cur = next,
        }
    }
    false
}

#[derive(Clone, Copy)]
enum EvictFilter {
    Any,
    FdOnly,
    BodyOnly,
}

impl Cache {
    fn new(global_fds: Arc<AtomicUsize>, global_fd_limit: usize) -> Self {
        Self::with_body_budget(
            global_fds,
            global_fd_limit,
            global_cached_body_bytes(),
            GLOBAL_CACHED_BODY_BUDGET,
        )
    }

    fn with_body_budget(
        global_fds: Arc<AtomicUsize>,
        global_fd_limit: usize,
        global_body_bytes: Arc<AtomicUsize>,
        global_body_limit: usize,
    ) -> Self {
        Self {
            entries: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            hand: 0,
            open_fds: 0,
            global_fds,
            global_fd_limit,
            cached_body_bytes: 0,
            global_body_bytes,
            global_body_limit,
        }
    }

    fn get(&self, path: &Path, trailing_slash: bool, ttl: Duration) -> Option<Arc<CachedFile>> {
        let lookup = CacheKeyRef {
            path,
            trailing_slash,
        };
        let &slot_index = self.entries.get(&lookup as &dyn CacheKeyLookup)?;
        let slot = self.slots.get(slot_index)?.as_ref()?;
        if slot.value.opened_at.elapsed() >= ttl {
            return None;
        }
        if !slot.visited.load(Ordering::Relaxed) {
            slot.visited.store(true, Ordering::Relaxed);
        }
        Some(slot.value.clone())
    }

    fn remove_slot(&mut self, slot_index: usize) {
        if let Some(old) = self.slots[slot_index].take() {
            if old.value.file.is_some() {
                self.open_fds = self.open_fds.saturating_sub(1);
                self.global_fds.fetch_sub(1, Ordering::AcqRel);
            }
            if let Some(body) = &old.value.body {
                let len = body.len();
                if len > 0 {
                    self.cached_body_bytes = self.cached_body_bytes.saturating_sub(len);
                    self.global_body_bytes.fetch_sub(len, Ordering::AcqRel);
                }
            }
            self.entries.remove(&old.key);
            self.free.push(slot_index);
        }
    }

    fn remove_key(&mut self, key: &CacheKey) {
        if let Some(&slot_index) = self.entries.get(key) {
            self.remove_slot(slot_index);
        }
    }

    fn evict_one(&mut self, ttl: Duration, filter: EvictFilter) -> bool {
        let len = self.slots.len();
        if len == 0 {
            return false;
        }
        for _ in 0..(len * 2) {
            let idx = self.hand % len;
            self.hand = (idx + 1) % len;
            let Some(slot) = self.slots[idx].as_ref() else {
                continue;
            };
            match filter {
                EvictFilter::Any => {}
                EvictFilter::FdOnly if slot.value.file.is_none() => continue,
                EvictFilter::BodyOnly if slot.value.body.as_ref().is_none_or(Bytes::is_empty) => {
                    continue;
                }
                _ => {}
            }
            if slot.value.opened_at.elapsed() >= ttl || !slot.visited.swap(false, Ordering::Relaxed)
            {
                self.remove_slot(idx);
                return true;
            }
        }
        false
    }

    fn acquire_fd_slot(&mut self, ttl: Duration, fd_capacity: usize) -> bool {
        if fd_capacity == 0 || self.global_fd_limit == 0 {
            return false;
        }
        while self.open_fds >= fd_capacity {
            if !self.evict_one(ttl, EvictFilter::FdOnly) {
                return false;
            }
        }
        if try_acquire_global_fd(&self.global_fds, self.global_fd_limit) {
            self.open_fds += 1;
            return true;
        }
        // Global FD budget reached across instances; try freeing one local FD and re-acquiring.
        if self.evict_one(ttl, EvictFilter::FdOnly)
            && try_acquire_global_fd(&self.global_fds, self.global_fd_limit)
        {
            self.open_fds += 1;
            return true;
        }
        false
    }

    fn acquire_body_budget(&mut self, bytes: usize, ttl: Duration) -> bool {
        if bytes == 0 {
            return true;
        }
        if bytes > self.global_body_limit {
            return false;
        }
        if try_acquire_global_bytes(&self.global_body_bytes, bytes, self.global_body_limit) {
            self.cached_body_bytes += bytes;
            return true;
        }
        while self.cached_body_bytes > 0 {
            if !self.evict_one(ttl, EvictFilter::BodyOnly) {
                break;
            }
            if try_acquire_global_bytes(&self.global_body_bytes, bytes, self.global_body_limit) {
                self.cached_body_bytes += bytes;
                return true;
            }
        }
        false
    }

    fn insert(
        &mut self,
        key: CacheKey,
        file: Arc<CachedFile>,
        ttl: Duration,
        capacity: usize,
        fd_capacity: usize,
    ) {
        if capacity == 0 || ttl.is_zero() {
            return;
        }
        let mut stored = file;
        if let Some(&slot_index) = self.entries.get(&key) {
            let (had_fd, old_body_len) =
                self.slots[slot_index].as_ref().map_or((false, 0), |slot| {
                    (
                        slot.value.file.is_some(),
                        slot.value.body.as_ref().map_or(0, Bytes::len),
                    )
                });
            if had_fd {
                self.open_fds = self.open_fds.saturating_sub(1);
                self.global_fds.fetch_sub(1, Ordering::AcqRel);
            }
            if old_body_len > 0 {
                self.cached_body_bytes = self.cached_body_bytes.saturating_sub(old_body_len);
                self.global_body_bytes
                    .fetch_sub(old_body_len, Ordering::AcqRel);
            }
            if (had_fd || old_body_len > 0)
                && let Some(slot) = self.slots[slot_index].as_mut()
            {
                // Temporarily release FD and body ownership before potential eviction scans.
                slot.value = Arc::new(slot.value.without_fd_and_body());
            }
            if stored.file.is_some() && !self.acquire_fd_slot(ttl, fd_capacity) {
                stored = Arc::new(stored.without_fd());
            }
            let body_len = stored.body.as_ref().map_or(0, Bytes::len);
            if body_len > 0 && !self.acquire_body_budget(body_len, ttl) {
                stored = Arc::new(stored.without_body());
            }
            if let Some(&idx) = self.entries.get(&key)
                && let Some(slot) = self.slots[idx].as_mut()
            {
                slot.value = stored;
                slot.visited.store(true, Ordering::Relaxed);
                return;
            }
            // Key's slot was evicted during budget acquisition; refund and fall through to fresh insert.
            if stored.file.is_some() {
                self.open_fds = self.open_fds.saturating_sub(1);
                self.global_fds.fetch_sub(1, Ordering::AcqRel);
            }
            if let Some(body) = &stored.body {
                let len = body.len();
                if len > 0 {
                    self.cached_body_bytes = self.cached_body_bytes.saturating_sub(len);
                    self.global_body_bytes.fetch_sub(len, Ordering::AcqRel);
                }
            }
        }
        while self.entries.len() >= capacity {
            if !self.evict_one(ttl, EvictFilter::Any) {
                break;
            }
        }
        if stored.file.is_some() && !self.acquire_fd_slot(ttl, fd_capacity) {
            stored = Arc::new(stored.without_fd());
        }
        let body_len = stored.body.as_ref().map_or(0, Bytes::len);
        if body_len > 0 && !self.acquire_body_budget(body_len, ttl) {
            stored = Arc::new(stored.without_body());
        }
        let slot = CacheSlot {
            key: key.clone(),
            value: stored,
            visited: AtomicBool::new(true),
        };
        let slot_index = if let Some(idx) = self.free.pop() {
            self.slots[idx] = Some(slot);
            idx
        } else {
            let idx = self.slots.len();
            self.slots.push(Some(slot));
            idx
        };
        self.entries.insert(key, slot_index);
    }
}

impl CachedFile {
    fn without_fd(&self) -> Self {
        Self {
            file: None,
            body: self.body.clone(),
            relative: self.relative.clone(),
            length: self.length,
            content_type: self.content_type.clone(),
            etag: self.etag.clone(),
            last_modified: self.last_modified.clone(),
            identity: FileIdentity {
                length: self.identity.length,
                modified: self.identity.modified,
                #[cfg(unix)]
                inode: self.identity.inode,
            },
            modified: self.modified,
            redirect: self.redirect.clone(),
            cache_key: self.cache_key.clone(),
            response_header_prefix: self.response_header_prefix.clone(),
            opened_at: self.opened_at,
        }
    }

    fn without_body(&self) -> Self {
        Self {
            file: self.file.clone(),
            body: None,
            relative: self.relative.clone(),
            length: self.length,
            content_type: self.content_type.clone(),
            etag: self.etag.clone(),
            last_modified: self.last_modified.clone(),
            identity: FileIdentity {
                length: self.identity.length,
                modified: self.identity.modified,
                #[cfg(unix)]
                inode: self.identity.inode,
            },
            modified: self.modified,
            redirect: self.redirect.clone(),
            cache_key: self.cache_key.clone(),
            response_header_prefix: self.response_header_prefix.clone(),
            opened_at: self.opened_at,
        }
    }

    fn without_fd_and_body(&self) -> Self {
        Self {
            file: None,
            body: None,
            relative: self.relative.clone(),
            length: self.length,
            content_type: self.content_type.clone(),
            etag: self.etag.clone(),
            last_modified: self.last_modified.clone(),
            identity: FileIdentity {
                length: self.identity.length,
                modified: self.identity.modified,
                #[cfg(unix)]
                inode: self.identity.inode,
            },
            modified: self.modified,
            redirect: self.redirect.clone(),
            cache_key: self.cache_key.clone(),
            response_header_prefix: self.response_header_prefix.clone(),
            opened_at: self.opened_at,
        }
    }
}

#[derive(Clone)]
enum InflightOutcome {
    Ok(Arc<CachedFile>),
    BadRequest,
    NotFound,
    Forbidden,
    Io(io::ErrorKind, String),
}

impl InflightOutcome {
    fn from_result(result: &Result<Arc<CachedFile>, StaticError>) -> Self {
        match result {
            Ok(file) => Self::Ok(file.clone()),
            Err(StaticError::BadRequest) => Self::BadRequest,
            Err(StaticError::NotFound) => Self::NotFound,
            Err(StaticError::Forbidden) => Self::Forbidden,
            Err(StaticError::Io(err)) => Self::Io(err.kind(), err.to_string()),
        }
    }

    fn into_result(self) -> Result<Arc<CachedFile>, StaticError> {
        match self {
            Self::Ok(file) => Ok(file),
            Self::BadRequest => Err(StaticError::BadRequest),
            Self::NotFound => Err(StaticError::NotFound),
            Self::Forbidden => Err(StaticError::Forbidden),
            Self::Io(kind, message) => Err(StaticError::Io(io::Error::new(kind, message))),
        }
    }
}

struct InflightGuard<'a> {
    inflight: &'a Mutex<HashMap<CacheKey, watch::Receiver<Option<InflightOutcome>>>>,
    key: Option<CacheKey>,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut map = self
                .inflight
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.remove(&key);
        }
    }
}

pub struct StaticFiles {
    root: File,
    protected: ProtectedPaths,
    indexes: Vec<PathBuf>,
    pub response_headers: Arc<HeaderMap>,
    pub(crate) site_metrics: Option<Arc<crate::metrics::SiteMetrics>>,
    ttl: Duration,
    capacity: usize,
    fd_capacity: usize,
    cache: RwLock<Cache>,
    inflight: Mutex<HashMap<CacheKey, watch::Receiver<Option<InflightOutcome>>>>,
}

fn process_fd_budget() -> usize {
    #[cfg(unix)]
    {
        static PROCESS_FD_BUDGET: OnceLock<usize> = OnceLock::new();
        *PROCESS_FD_BUDGET.get_or_init(|| {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
            if rc != 0 || limit.rlim_cur == libc::RLIM_INFINITY {
                return 256;
            }
            let soft = usize::try_from(limit.rlim_cur).unwrap_or(1024);
            if soft < 32 {
                0
            } else {
                (soft / 4).clamp(16, 256)
            }
        })
    }
    #[cfg(not(unix))]
    {
        0
    }
}

fn max_cached_fds(capacity: usize) -> usize {
    capacity.min(process_fd_budget())
}

impl StaticFiles {
    pub fn new(config: &SiteConfig, global: &Config) -> Result<Option<Arc<Self>>, StaticError> {
        Self::new_with_metrics(config, global, None)
    }

    pub(crate) fn new_with_metrics(
        config: &SiteConfig,
        global: &Config,
        site_metrics: Option<Arc<crate::metrics::SiteMetrics>>,
    ) -> Result<Option<Arc<Self>>, StaticError> {
        let Some(root) = &config.root else {
            return Ok(None);
        };
        let ordered = config.ordered_response_headers();
        Self::with_root_and_metrics(root, &config.index, &ordered, global, site_metrics).map(Some)
    }

    pub(crate) fn with_root(
        path: &Path,
        index: &[String],
        headers: &[(String, String)],
        global: &Config,
    ) -> Result<Arc<Self>, StaticError> {
        Self::with_root_and_metrics(path, index, headers, global, None)
    }

    pub(crate) fn with_root_and_metrics(
        path: &Path,
        index: &[String],
        headers: &[(String, String)],
        global: &Config,
        site_metrics: Option<Arc<crate::metrics::SiteMetrics>>,
    ) -> Result<Arc<Self>, StaticError> {
        let path = path.canonicalize()?;
        let protected = ProtectedPaths::new(&path, global)?;
        let root = open_root_canonical(&path)?;
        let mut response_headers = HeaderMap::new();
        for (name, value) in headers {
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                response_headers.insert(name, value);
            }
        }
        let capacity = global.static_cache_entries;
        Ok(Arc::new(Self {
            root,
            protected,
            indexes: if index.is_empty() {
                vec![PathBuf::from("index.html"), PathBuf::from("index.htm")]
            } else {
                index.iter().map(PathBuf::from).collect()
            },
            response_headers: Arc::new(response_headers),
            site_metrics,
            ttl: Duration::from_secs(global.static_cache_ttl_secs),
            capacity,
            fd_capacity: max_cached_fds(capacity),
            cache: RwLock::new(Cache::new(global_cached_fds(), process_fd_budget())),
            inflight: Mutex::new(HashMap::new()),
        }))
    }

    #[inline]
    pub(crate) fn is_fresh_cached(&self, file: &CachedFile) -> bool {
        !self.ttl.is_zero() && self.capacity > 0 && file.opened_at.elapsed() < self.ttl
    }

    pub(crate) fn resolve_cached(&self, uri_path: &str) -> Option<Arc<CachedFile>> {
        if self.ttl.is_zero() || self.capacity == 0 || uri_path.contains('%') {
            return None;
        }
        let (relative, trailing_slash) = raw_relative_path_ref(uri_path)?;
        if self.protected.contains(relative) {
            return None;
        }
        let hit = self
            .cache
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(relative, trailing_slash, self.ttl);
        if hit.is_some() {
            crate::metrics::global()
                .total_static_hits
                .fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    pub async fn resolve(self: &Arc<Self>, uri_path: &str) -> Result<Arc<CachedFile>, StaticError> {
        let (owned_path, trailing_slash) = if uri_path.contains('%') {
            let (relative, trailing) =
                safe_relative_path_with_slash(uri_path).ok_or(StaticError::BadRequest)?;
            (Some(relative), trailing)
        } else {
            let (relative_ref, trailing) =
                raw_relative_path_ref(uri_path).ok_or(StaticError::BadRequest)?;
            if self.protected.contains(relative_ref) {
                return Err(StaticError::NotFound);
            }
            if !self.ttl.is_zero()
                && self.capacity > 0
                && let Some(file) = self.cached(relative_ref, trailing)?
            {
                crate::metrics::global()
                    .total_static_hits
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(file);
            }
            (Some(relative_ref.to_path_buf()), trailing)
        };
        let relative = owned_path.expect("path resolved");
        if self.protected.contains(&relative) {
            return Err(StaticError::NotFound);
        }
        if !self.ttl.is_zero()
            && self.capacity > 0
            && let Some(file) = self.cached(&relative, trailing_slash)?
        {
            crate::metrics::global()
                .total_static_hits
                .fetch_add(1, Ordering::Relaxed);
            return Ok(file);
        }

        crate::metrics::global()
            .total_static_misses
            .fetch_add(1, Ordering::Relaxed);

        let key = CacheKey {
            path: relative,
            trailing_slash,
        };
        loop {
            let leader_tx = {
                let mut inflight = self
                    .inflight
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(rx) = inflight.get(&key) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    inflight.insert(key.clone(), rx);
                    Ok(tx)
                }
            };
            match leader_tx {
                Err(mut rx) => {
                    if rx.wait_for(|outcome| outcome.is_some()).await.is_ok()
                        && let Some(outcome) = rx.borrow().clone()
                    {
                        return outcome.into_result();
                    }
                    // Leader was cancelled before publishing; re-check cache or become leader.
                    if !self.ttl.is_zero()
                        && self.capacity > 0
                        && let Some(file) = self.cached(&key.path, key.trailing_slash)?
                    {
                        return Ok(file);
                    }
                }
                Ok(tx) => {
                    let mut guard = InflightGuard {
                        inflight: &self.inflight,
                        key: Some(key.clone()),
                    };
                    let files = self.clone();
                    let open_key = key.clone();
                    let result = tokio::task::spawn_blocking(move || {
                        match files.open(&open_key.path, open_key.trailing_slash) {
                            Ok(file) => {
                                files.insert(open_key, file.clone());
                                Ok(file)
                            }
                            Err(error) => {
                                files.evict(&open_key);
                                Err(error)
                            }
                        }
                    })
                    .await
                    .map_err(|error| StaticError::Io(io::Error::other(error.to_string())))
                    .and_then(|res| res);
                    let outcome = InflightOutcome::from_result(&result);
                    if let Some(k) = guard.key.take() {
                        let mut inflight = self
                            .inflight
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        inflight.remove(&k);
                    }
                    let _ = tx.send_replace(Some(outcome));
                    return result;
                }
            }
        }
    }

    pub(crate) fn open_for_streaming_checked(
        &self,
        cached: &Arc<CachedFile>,
    ) -> Result<(File, Arc<CachedFile>), StaticError> {
        let evict_stale = || {
            if let Some(key) = &cached.cache_key {
                self.evict(key);
            }
        };
        if self.protected.contains(&cached.relative) {
            evict_stale();
            return Err(StaticError::NotFound);
        }
        let file = match open_at(&self.root, &cached.relative, false, &self.protected) {
            Ok(file) => file,
            Err(error) => {
                evict_stale();
                return Err(map_open_error(error));
            }
        };
        let metadata = match file.metadata() {
            Ok(meta) => meta,
            Err(error) => {
                evict_stale();
                return Err(error.into());
            }
        };
        if self.protected.contains_metadata(&metadata) || !metadata.is_file() {
            evict_stale();
            return Err(StaticError::NotFound);
        }
        let current = if FileIdentity::from(&metadata) == cached.identity {
            cached.clone()
        } else {
            let cached_fd = file.try_clone().ok();
            let refreshed = self.entry(
                cached_fd,
                cached.relative.clone(),
                metadata,
                true,
                cached.cache_key.clone(),
            )?;
            if let Some(key) = &cached.cache_key {
                self.insert(key.clone(), refreshed.clone());
            }
            refreshed
        };
        Ok((file, current))
    }

    pub(crate) async fn open_for_streaming_static(
        self: &Arc<Self>,
        cached: &Arc<CachedFile>,
    ) -> Result<(File, Arc<CachedFile>), StaticError> {
        let files = self.clone();
        let cached = cached.clone();
        tokio::task::spawn_blocking(move || files.open_for_streaming_checked(&cached))
            .await
            .map_err(|error| StaticError::Io(io::Error::other(error.to_string())))?
    }

    fn cached(
        &self,
        relative: &Path,
        trailing_slash: bool,
    ) -> Result<Option<Arc<CachedFile>>, StaticError> {
        let cache = self
            .cache
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(cache.get(relative, trailing_slash, self.ttl))
    }

    fn open(&self, relative: &Path, trailing_slash: bool) -> Result<Arc<CachedFile>, StaticError> {
        let cache_key = Some(CacheKey {
            path: relative.to_path_buf(),
            trailing_slash,
        });
        let require_dir = trailing_slash && !relative.as_os_str().is_empty();
        let file =
            open_at(&self.root, relative, require_dir, &self.protected).map_err(map_open_error)?;
        let metadata = file.metadata()?;
        if metadata.is_dir() {
            for index in &self.indexes {
                let idx_relative = relative.join(index);
                if self.protected.contains(&idx_relative) {
                    continue;
                }
                match open_at(&self.root, &idx_relative, false, &self.protected) {
                    Ok(file) => {
                        let metadata = file.metadata()?;
                        if self.protected.contains_metadata(&metadata) {
                            continue;
                        }
                        if metadata.is_file() {
                            if !trailing_slash && !relative.as_os_str().is_empty() {
                                return Ok(self.redirect_entry(relative, cache_key));
                            }
                            return self.entry(Some(file), idx_relative, metadata, true, cache_key);
                        }
                    }
                    Err(error) => match map_open_error(error) {
                        StaticError::NotFound => continue,
                        other => return Err(other),
                    },
                }
            }
            return Err(StaticError::NotFound);
        }
        if !metadata.is_file() {
            return Err(StaticError::NotFound);
        }
        self.entry(
            Some(file),
            relative.to_path_buf(),
            metadata,
            true,
            cache_key,
        )
    }

    fn redirect_entry(&self, relative: &Path, cache_key: Option<CacheKey>) -> Arc<CachedFile> {
        let mut location = String::with_capacity(relative.as_os_str().len() + 2);
        location.push('/');
        for component in relative.components() {
            if let Component::Normal(segment) = component {
                let text = segment.to_string_lossy();
                let encoded = percent_encoding::utf8_percent_encode(&text, LOOKUP_ENCODE);
                use std::fmt::Write;
                let _ = write!(location, "{encoded}/");
            }
        }
        let location_header =
            HeaderValue::from_str(&location).unwrap_or_else(|_| HeaderValue::from_static("/"));
        Arc::new(CachedFile {
            file: None,
            body: Some(Bytes::new()),
            relative: relative.to_path_buf(),
            length: 0,
            content_type: HeaderValue::from_static("text/plain; charset=utf-8"),
            etag: HeaderValue::from_static("\"0\""),
            last_modified: None,
            identity: FileIdentity::default(),
            modified: None,
            redirect: Some(location_header),
            cache_key,
            response_header_prefix: Bytes::new(),
            opened_at: Instant::now(),
        })
    }

    fn entry(
        &self,
        file: Option<File>,
        relative: PathBuf,
        metadata: Metadata,
        cacheable: bool,
        cache_key: Option<CacheKey>,
    ) -> Result<Arc<CachedFile>, StaticError> {
        if self.protected.contains_metadata(&metadata) {
            return Err(StaticError::NotFound);
        }
        let identity = FileIdentity::from(&metadata);
        #[cfg(unix)]
        let body = if cacheable && self.capacity != 0 && !self.ttl.is_zero() {
            use std::os::unix::fs::FileExt;

            file.as_ref().and_then(|f| {
                usize::try_from(identity.length)
                    .ok()
                    .filter(|&length| length <= MAX_CACHED_BODY)
                    .and_then(|length| {
                        let mut body = vec![0; length];
                        f.read_exact_at(&mut body, 0).ok()?;
                        let current = f.metadata().ok()?;
                        (FileIdentity::from(&current) == identity).then(|| Bytes::from(body))
                    })
            })
        } else {
            None
        };
        #[cfg(not(unix))]
        let body = {
            let _ = cacheable;
            None
        };
        // Release the OS file descriptor immediately whenever the body is cached in memory.
        let stored_file = if body.is_some() {
            None
        } else {
            file.map(Arc::new)
        };
        let content_type = HeaderValue::from_str(
            mime_guess::from_path(&relative)
                .first_or_octet_stream()
                .essence_str(),
        )
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let (etag, last_modified, modified) = validators(&identity);
        let configured_type = self
            .response_headers
            .get(header::CONTENT_TYPE)
            .unwrap_or(&content_type);
        let mut response_prefix = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: {}\r\nAccept-Ranges: bytes\r\nETag: {}\r\n",
            metadata.len(),
            configured_type
                .to_str()
                .unwrap_or("application/octet-stream"),
            etag.to_str().unwrap(),
        );
        use std::fmt::Write;
        if let Some(date) = &last_modified {
            write!(
                response_prefix,
                "Last-Modified: {}\r\n",
                date.to_str().unwrap()
            )
            .expect("write to string");
        }
        for (name, value) in self.response_headers.iter() {
            if !matches!(
                name.as_str(),
                "content-length"
                    | "connection"
                    | "transfer-encoding"
                    | "content-type"
                    | "accept-ranges"
                    | "etag"
                    | "last-modified"
                    | "content-range"
                    | "date"
            ) && let Ok(value) = value.to_str()
            {
                write!(response_prefix, "{}: {value}\r\n", name.as_str()).expect("write to string");
            }
        }
        Ok(Arc::new(CachedFile {
            file: stored_file,
            body,
            relative,
            length: metadata.len(),
            content_type,
            etag,
            identity,
            last_modified,
            modified,
            redirect: None,
            cache_key,
            response_header_prefix: Bytes::from(response_prefix),
            opened_at: Instant::now(),
        }))
    }

    fn insert(&self, key: CacheKey, file: Arc<CachedFile>) {
        if self.capacity == 0 || self.ttl.is_zero() {
            return;
        }
        let mut cache = self
            .cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.insert(key, file, self.ttl, self.capacity, self.fd_capacity);
    }

    fn evict(&self, key: &CacheKey) {
        if !self
            .cache
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .contains_key(key)
        {
            return;
        }
        let mut cache = self
            .cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.remove_key(key);
    }
}

fn map_open_error(error: io::Error) -> StaticError {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => StaticError::NotFound,
        io::ErrorKind::PermissionDenied => StaticError::Forbidden,
        _ if error.raw_os_error() == Some(libc::ELOOP) => StaticError::Forbidden,
        #[cfg(unix)]
        _ if matches!(
            error.raw_os_error(),
            Some(libc::ENXIO) | Some(libc::EOPNOTSUPP)
        ) =>
        {
            StaticError::NotFound
        }
        _ => error.into(),
    }
}

#[derive(Default)]
struct ProtectedPaths {
    files: Vec<PathBuf>,
    data_dir: Option<PathBuf>,
    data_dir_abs: Option<PathBuf>,
    effective_data_dir: Option<PathBuf>,
    effective_data_dir_abs: Option<PathBuf>,
    local_pki_dir: Option<PathBuf>,
    local_pki_dir_abs: Option<PathBuf>,
    #[cfg(unix)]
    identities: Vec<(u64, u64)>,
    #[cfg(unix)]
    data_dir_identity: RwLock<Option<(u64, u64)>>,
    #[cfg(unix)]
    effective_data_dir_identity: RwLock<Option<(u64, u64)>>,
    #[cfg(unix)]
    local_pki_dir_identity: RwLock<Option<(u64, u64)>>,
}

impl ProtectedPaths {
    fn new(root: &Path, config: &Config) -> io::Result<Self> {
        let mut protected = Self::default();
        for path in config
            .source_files
            .iter()
            .chain(config.sites.iter().flat_map(|site| {
                site.certificate_file
                    .iter()
                    .chain(&site.private_key_file)
                    .chain(site.certificates.iter().flat_map(|pair| {
                        std::iter::once(&pair.certificate_file)
                            .chain(std::iter::once(&pair.private_key_file))
                    }))
            }))
            .chain(config.streams.iter().flat_map(|stream| {
                stream.certificates.iter().flat_map(|pair| {
                    std::iter::once(&pair.certificate_file)
                        .chain(std::iter::once(&pair.private_key_file))
                })
            }))
            .chain({
                #[cfg(unix)]
                {
                    config
                        .metrics_addr
                        .as_ref()
                        .and_then(|addr| match addr {
                            crate::config::MetricsAddr::Unix(path) => Some(path),
                            crate::config::MetricsAddr::Tcp(_) => None,
                        })
                        .into_iter()
                }
                #[cfg(not(unix))]
                {
                    std::iter::empty()
                }
            })
        {
            if let Ok(canonical) = canonicalize_best_effort(path) {
                #[cfg(unix)]
                if let Ok(metadata) = std::fs::metadata(&canonical) {
                    use std::os::unix::fs::MetadataExt;
                    protected.identities.push((metadata.dev(), metadata.ino()));
                }
                if let Some(relative) = strip_prefix_fs(&canonical, root) {
                    protected.files.push(relative);
                }
            }
        }
        let data = canonicalize_best_effort(&config.data_dir)?;
        #[cfg(unix)]
        if let Ok(metadata) = std::fs::metadata(&data) {
            use std::os::unix::fs::MetadataExt;
            *protected
                .data_dir_identity
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                Some((metadata.dev(), metadata.ino()));
        }
        if starts_with_fs(root, &data) {
            protected.data_dir = Some(PathBuf::new());
            protected.data_dir_abs = Some(data);
        } else if let Some(relative) = strip_prefix_fs(&data, root) {
            protected.data_dir = Some(relative);
            protected.data_dir_abs = Some(data);
        } else {
            protected.data_dir_abs = Some(data);
        }
        if let Ok(eff_data) =
            canonicalize_best_effort(&crate::local_pki::resolve_effective_data_dir(config))
        {
            #[cfg(unix)]
            if let Ok(metadata) = std::fs::metadata(&eff_data) {
                use std::os::unix::fs::MetadataExt;
                *protected
                    .effective_data_dir_identity
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                    Some((metadata.dev(), metadata.ino()));
            }
            if starts_with_fs(root, &eff_data) {
                protected.effective_data_dir = Some(PathBuf::new());
                protected.effective_data_dir_abs = Some(eff_data);
            } else if let Some(relative) = strip_prefix_fs(&eff_data, root) {
                protected.effective_data_dir = Some(relative);
                protected.effective_data_dir_abs = Some(eff_data);
            } else {
                protected.effective_data_dir_abs = Some(eff_data);
            }
        }
        if let Ok(pki_dir) =
            canonicalize_best_effort(&crate::local_pki::resolve_local_pki_dir(config))
        {
            #[cfg(unix)]
            if let Ok(metadata) = std::fs::metadata(&pki_dir) {
                use std::os::unix::fs::MetadataExt;
                *protected
                    .local_pki_dir_identity
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                    Some((metadata.dev(), metadata.ino()));
            }
            if starts_with_fs(root, &pki_dir) {
                protected.local_pki_dir = Some(PathBuf::new());
                protected.local_pki_dir_abs = Some(pki_dir);
            } else if let Some(relative) = strip_prefix_fs(&pki_dir, root) {
                protected.local_pki_dir = Some(relative);
                protected.local_pki_dir_abs = Some(pki_dir);
            } else {
                protected.local_pki_dir_abs = Some(pki_dir);
            }
        }
        Ok(protected)
    }

    fn contains(&self, path: &Path) -> bool {
        self.files.iter().any(|file| paths_equal_fs(file, path))
            || self
                .data_dir
                .as_ref()
                .is_some_and(|data| starts_with_fs(path, data))
            || self
                .effective_data_dir
                .as_ref()
                .is_some_and(|eff| starts_with_fs(path, eff))
            || self
                .local_pki_dir
                .as_ref()
                .is_some_and(|pki| starts_with_fs(path, pki))
    }

    fn has_dir_protection(&self) -> bool {
        self.data_dir.is_some()
            || self.data_dir_abs.is_some()
            || self.effective_data_dir.is_some()
            || self.effective_data_dir_abs.is_some()
            || self.local_pki_dir.is_some()
            || self.local_pki_dir_abs.is_some()
    }

    fn contains_metadata(&self, _metadata: &Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let pair = (_metadata.dev(), _metadata.ino());
            if self.identities.contains(&pair) {
                return true;
            }
            let check_dir_slot =
                |slot: &RwLock<Option<(u64, u64)>>, abs: Option<&PathBuf>| -> bool {
                    let cached = *slot.read().unwrap_or_else(|poisoned| poisoned.into_inner());
                    if cached == Some(pair) {
                        return true;
                    }
                    if (cached.is_none() || _metadata.is_dir())
                        && let Some(dir_abs) = abs
                    {
                        let refreshed = std::fs::metadata(dir_abs)
                            .ok()
                            .map(|meta| (meta.dev(), meta.ino()));
                        if refreshed != cached {
                            *slot
                                .write()
                                .unwrap_or_else(|poisoned| poisoned.into_inner()) = refreshed;
                        }
                        return refreshed == Some(pair);
                    }
                    false
                };
            if check_dir_slot(&self.data_dir_identity, self.data_dir_abs.as_ref()) {
                return true;
            }
            if check_dir_slot(
                &self.effective_data_dir_identity,
                self.effective_data_dir_abs.as_ref(),
            ) {
                return true;
            }
            if check_dir_slot(
                &self.local_pki_dir_identity,
                self.local_pki_dir_abs.as_ref(),
            ) {
                return true;
            }
            false
        }
        #[cfg(not(unix))]
        false
    }
}

fn component_eq_fs(a: &OsStr, b: &OsStr) -> bool {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        if a == b {
            return true;
        }
        match (a.to_str(), b.to_str()) {
            (Some(a), Some(b)) if a.is_ascii() && b.is_ascii() => a.eq_ignore_ascii_case(b),
            (Some(a), Some(b)) => a.to_lowercase() == b.to_lowercase(),
            _ => false,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        a == b
    }
}

fn paths_equal_fs(a: &Path, b: &Path) -> bool {
    let mut a_iter = a.components();
    let mut b_iter = b.components();
    loop {
        match (a_iter.next(), b_iter.next()) {
            (None, None) => return true,
            (Some(Component::Normal(x)), Some(Component::Normal(y))) => {
                if !component_eq_fs(x, y) {
                    return false;
                }
            }
            (Some(x), Some(y)) => {
                if x != y {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

fn starts_with_fs(path: &Path, prefix: &Path) -> bool {
    let mut path_iter = path.components();
    for prefix_comp in prefix.components() {
        let Some(path_comp) = path_iter.next() else {
            return false;
        };
        match (path_comp, prefix_comp) {
            (Component::Normal(x), Component::Normal(y)) => {
                if !component_eq_fs(x, y) {
                    return false;
                }
            }
            (x, y) => {
                if x != y {
                    return false;
                }
            }
        }
    }
    true
}

fn strip_prefix_fs(path: &Path, prefix: &Path) -> Option<PathBuf> {
    let mut path_iter = path.components();
    for prefix_comp in prefix.components() {
        let path_comp = path_iter.next()?;
        match (path_comp, prefix_comp) {
            (Component::Normal(x), Component::Normal(y)) => {
                if !component_eq_fs(x, y) {
                    return None;
                }
            }
            (x, y) => {
                if x != y {
                    return None;
                }
            }
        }
    }
    let mut rest = PathBuf::new();
    for comp in path_iter {
        rest.push(comp.as_os_str());
    }
    Some(rest)
}

fn canonicalize_best_effort(path: &Path) -> io::Result<PathBuf> {
    let normalized = absolute_normalized(path)?;
    if let Ok(canonical) = normalized.canonicalize() {
        return Ok(canonical);
    }
    let mut suffix = Vec::new();
    let mut current = normalized.as_path();
    while let Some(name) = current.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = current.parent() else {
            break;
        };
        current = parent;
        if let Ok(mut canonical) = current.canonicalize() {
            for part in suffix.into_iter().rev() {
                canonical.push(part);
            }
            return Ok(canonical);
        }
    }
    Ok(normalized)
}

fn absolute_normalized(path: &Path) -> io::Result<PathBuf> {
    let mut result = PathBuf::new();
    for part in std::path::absolute(path)?.components() {
        if part == Component::ParentDir {
            result.pop();
        } else if part != Component::CurDir {
            result.push(part);
        }
    }
    Ok(result)
}

pub(crate) struct FileLookup(File, ProtectedPaths);

impl FileLookup {
    pub(crate) fn new(root: &Path, config: &Config) -> io::Result<Self> {
        let root = root.canonicalize()?;
        Ok(Self(
            open_root_canonical(&root)?,
            ProtectedPaths::new(&root, config)?,
        ))
    }

    pub(crate) fn candidates(&self, path: &str, strict: bool) -> Vec<(String, Metadata)> {
        if !path.contains(['*', '?', '[', '\\']) {
            let normalized = if path.starts_with("//") {
                format!("/{}", path.trim_start_matches('/'))
            } else {
                path.to_owned()
            };
            return self
                .metadata(&normalized, strict)
                .map(|metadata| vec![(normalized, metadata)])
                .unwrap_or_default();
        }
        let mut paths = Vec::new();
        let parts: Vec<_> = path.split('/').filter(|part| !part.is_empty()).collect();
        if parts.len() > 64 {
            return paths;
        }
        let patterns = parts
            .iter()
            .map(|part| lookup_pattern(part))
            .collect::<Option<Vec<_>>>();
        let Some(patterns) = patterns else {
            return paths;
        };
        let mut remaining = 50_000;
        self.walk(&patterns, &mut PathBuf::new(), &mut remaining, &mut paths);
        paths.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let directory = path.ends_with('/')
            || percent_encoding::percent_decode_str(path)
                .decode_utf8()
                .ok()
                .is_some_and(|decoded| decoded.ends_with('/'));
        paths
            .into_iter()
            .filter_map(|(mut path, metadata)| {
                if !file_kind_matches(&metadata, strict, directory) {
                    return None;
                }
                if directory && path != "/" {
                    path.push('/');
                }
                Some((path, metadata))
            })
            .collect()
    }

    fn metadata(&self, path: &str, strict: bool) -> Option<Metadata> {
        let (relative, trailing_slash) = safe_relative_path_with_slash(path)?;
        if self.1.contains(&relative) {
            return None;
        }
        let metadata = open_at(&self.0, &relative, false, &self.1)
            .ok()?
            .metadata()
            .ok()?;
        if self.1.contains_metadata(&metadata) {
            return None;
        }
        file_kind_matches(&metadata, strict, path.ends_with('/') || trailing_slash)
            .then_some(metadata)
    }

    fn walk(
        &self,
        segments: &[LookupPattern],
        relative: &mut PathBuf,
        budget: &mut usize,
        matches: &mut Vec<(String, Metadata)>,
    ) {
        if *budget == 0 || matches.len() >= 4096 || self.1.contains(relative) {
            return;
        }
        *budget -= 1;
        let Some((segment, remaining)) = segments.split_first() else {
            if let Some((path, metadata)) = relative.to_str().zip(
                open_at(&self.0, relative, false, &self.1)
                    .and_then(|file| file.metadata())
                    .ok(),
            ) {
                if self.1.contains_metadata(&metadata) {
                    return;
                }
                let escaped = percent_encoding::utf8_percent_encode(path, LOOKUP_ENCODE);
                matches.push((format!("/{escaped}"), metadata));
            }
            return;
        };
        match segment {
            LookupPattern::Exact(name) => {
                relative.push(name);
                self.walk(remaining, relative, budget, matches);
                relative.pop();
            }
            LookupPattern::Glob(pattern) => {
                let Ok(dir) = open_at(&self.0, relative, true, &self.1) else {
                    return;
                };
                if let Ok(names) = lookup_entries(&dir, budget) {
                    for name in names.into_iter().filter(|name| pattern.matches(name)) {
                        relative.push(name);
                        self.walk(remaining, relative, budget, matches);
                        relative.pop();
                    }
                }
            }
        }
    }
}

const LOOKUP_ENCODE: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b'%')
    .add(b'?')
    .add(b'#')
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'`')
    .add(b'\\');

fn file_kind_matches(metadata: &Metadata, strict: bool, directory: bool) -> bool {
    if directory {
        metadata.is_dir()
    } else {
        metadata.is_file() || !strict && metadata.is_dir()
    }
}

enum LookupPattern {
    Exact(String),
    Glob(glob::Pattern),
}

#[derive(Clone, Copy)]
struct ClassAtom {
    ch: char,
    from_raw_glob: bool,
}

fn emit_glob_char_class(out: &mut String, negated: bool, atoms: &[ClassAtom]) -> Option<()> {
    if atoms.is_empty() {
        return None;
    }
    let mut has_rbracket = false;
    let mut has_hyphen_single = false;
    let mut ranges: Vec<(char, char)> = Vec::new();
    let mut singles: Vec<char> = Vec::new();

    let mut idx = 0usize;
    while idx < atoms.len() {
        let lo = atoms[idx];
        if idx + 2 < atoms.len() && atoms[idx + 1].from_raw_glob && atoms[idx + 1].ch == '-' {
            let hi = atoms[idx + 2];
            ranges.push((lo.ch, hi.ch));
            idx += 3;
            continue;
        }
        match lo.ch {
            ']' => has_rbracket = true,
            '-' => has_hyphen_single = true,
            ch => {
                if !singles.contains(&ch) {
                    singles.push(ch);
                }
            }
        }
        idx += 1;
    }

    // If a positive class contains only `!` (e.g. `[%21]`) with no other characters or ranges,
    // emit literal `!` directly because `glob::Pattern` treats `chars[1] == '!'` inside `[...]` as negation.
    if !negated
        && !has_rbracket
        && !has_hyphen_single
        && ranges.is_empty()
        && singles.as_slice() == ['!']
    {
        out.push('!');
        return Some(());
    }

    out.push('[');
    if negated {
        out.push('!');
    }
    if has_rbracket {
        // `glob::Pattern` treats `]` immediately after `[` or `[!` as a literal `]` member.
        out.push(']');
    } else if !negated {
        // Ensure the first character after `[` in a positive class is never `!` (negation) or `-`.
        let first_would_be_bang = singles
            .first()
            .copied()
            .or_else(|| ranges.first().map(|(lo, _)| *lo))
            == Some('!');
        if first_would_be_bang {
            if let Some(pos) = singles.iter().position(|&c| c != '!') {
                singles.swap(0, pos);
            } else if let Some(&(_, hi)) = ranges.iter().find(|&&(_, hi)| hi != '!') {
                out.push(hi);
                out.push('-');
                out.push(hi);
            }
        }
    }

    for &(lo, hi) in &ranges {
        if lo == ']' || hi == ']' {
            // `]` cannot appear mid-class in `glob::Pattern`; expand small ASCII range or reject if invalid.
            if lo > hi || (hi as u32).saturating_sub(lo as u32) > 256 {
                return None;
            }
            for code in (lo as u32)..=(hi as u32) {
                if let Some(c) = char::from_u32(code) {
                    match c {
                        ']' => {
                            if !has_rbracket {
                                // Restarting isn't needed if we just disallow unescaped `]` as range endpoint,
                                // which was already closed earlier if unencoded; `%5D` as range endpoint is rare.
                                has_rbracket = true;
                            }
                        }
                        '-' => has_hyphen_single = true,
                        other => {
                            if !singles.contains(&other) {
                                singles.push(other);
                            }
                        }
                    }
                }
            }
        } else {
            out.push(lo);
            out.push('-');
            out.push(hi);
        }
    }
    let _ = has_rbracket;

    for ch in singles {
        // Emit each single character as a 3-char `c-c` range so `glob::Pattern`'s
        // `parse_char_specifiers` consumes `i += 3` and never merges it with a trailing `-`.
        out.push(ch);
        out.push('-');
        out.push(ch);
    }
    if has_hyphen_single {
        // At the final position before closing `]`, `i + 3 <= s.len()` is false in `glob::Pattern`,
        // so `-` is parsed unambiguously as `SingleChar('-')`.
        out.push('-');
    }
    out.push(']');
    Some(())
}

fn lookup_pattern(segment: &str) -> Option<LookupPattern> {
    let decoded = percent_encoding::percent_decode_str(segment)
        .decode_utf8()
        .ok()?;
    if matches!(decoded.as_ref(), "." | "..") || decoded.contains(['/', '\0']) {
        return None;
    }
    if !segment.contains(['*', '?', '[', '\\']) {
        return Some(LookupPattern::Exact(decoded.into_owned()));
    }
    let mut translated = String::with_capacity(segment.len() + 16);
    let bytes = segment.as_bytes();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_negated = false;
    let mut class_atoms: Vec<ClassAtom> = Vec::new();
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let mut end = i;
            while let Some(escape) = bytes.get(end..end + 3) {
                if escape[0] != b'%' || !escape[1..].iter().all(u8::is_ascii_hexdigit) {
                    break;
                }
                end += 3;
            }
            if end == i {
                if in_class {
                    class_atoms.push(ClassAtom {
                        ch: '%',
                        from_raw_glob: false,
                    });
                } else {
                    translated.push('%');
                }
                i += 1;
            } else {
                let literal = percent_encoding::percent_decode_str(&segment[i..end])
                    .decode_utf8()
                    .ok()?;
                if in_class {
                    for ch in literal.chars() {
                        class_atoms.push(ClassAtom {
                            ch,
                            from_raw_glob: false,
                        });
                    }
                } else {
                    translated.push_str(&glob::Pattern::escape(&literal));
                }
                i = end;
            }
            continue;
        }
        let ch = segment[i..].chars().next()?;
        i += ch.len_utf8();
        match ch {
            '\\' => {
                let escaped = segment[i..].chars().next()?;
                i += escaped.len_utf8();
                if in_class {
                    class_atoms.push(ClassAtom {
                        ch: escaped,
                        from_raw_glob: false,
                    });
                } else {
                    translated.push_str(&glob::Pattern::escape(&escaped.to_string()));
                }
            }
            '[' if !in_class => {
                in_class = true;
                class_negated = false;
                class_atoms.clear();
                if let Some(next) = segment[i..].chars().next()
                    && matches!(next, '^' | '!')
                {
                    i += next.len_utf8();
                    class_negated = true;
                }
                if let Some(']') = segment[i..].chars().next() {
                    i += 1;
                    class_atoms.push(ClassAtom {
                        ch: ']',
                        from_raw_glob: true,
                    });
                }
            }
            ']' if in_class => {
                in_class = false;
                emit_glob_char_class(&mut translated, class_negated, &class_atoms)?;
                class_atoms.clear();
            }
            '*' if !in_class => {
                while bytes.get(i) == Some(&b'*') {
                    i += 1;
                }
                translated.push('*');
            }
            other if in_class => {
                class_atoms.push(ClassAtom {
                    ch: other,
                    from_raw_glob: true,
                });
            }
            other => translated.push(other),
        }
    }
    if in_class || matches!(translated.as_str(), "." | "..") {
        return None;
    }
    glob::Pattern::new(&translated)
        .ok()
        .map(LookupPattern::Glob)
}

#[cfg(unix)]
fn lookup_entries(directory: &File, budget: &mut usize) -> io::Result<Vec<String>> {
    use std::{
        ffi::CStr,
        os::fd::{AsRawFd, IntoRawFd},
    };

    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    use std::os::fd::FromRawFd;
    let file = unsafe { File::from_raw_fd(fd) };
    let dir = unsafe { libc::fdopendir(file.as_raw_fd()) };
    if dir.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _fd = file.into_raw_fd();
    let mut names = Vec::new();
    while *budget > 0 {
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            break;
        }
        *budget -= 1;
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if let Ok(name) = name.to_str()
            && !matches!(name, "." | "..")
        {
            names.push(name.to_owned());
        }
    }
    unsafe { libc::closedir(dir) };
    names.sort_unstable();
    Ok(names)
}

#[cfg(not(unix))]
fn lookup_entries(_directory: &File, _budget: &mut usize) -> io::Result<Vec<String>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "secure file descriptors require Unix",
    ))
}

fn open_root_canonical(path: &Path) -> io::Result<File> {
    let root = File::open(path)?;
    if root.metadata()?.is_dir() {
        Ok(root)
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "static root is not a directory",
        ))
    }
}

fn validate_relative_segments(decoded: &str) -> Option<(&Path, bool)> {
    if decoded.as_bytes().contains(&0) {
        return None;
    }
    let trailing_slash = decoded.ends_with('/') || decoded.is_empty();
    let trimmed = decoded.trim_start_matches('/');
    if trimmed.split('/').any(|seg| matches!(seg, "." | "..")) {
        return None;
    }
    let relative = Path::new(trimmed);
    #[cfg(not(unix))]
    if relative
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
    {
        return None;
    }
    Some((relative, trailing_slash))
}

fn raw_relative_path_ref(path: &str) -> Option<(&Path, bool)> {
    validate_relative_segments(path)
}

fn safe_relative_path_with_slash(path: &str) -> Option<(PathBuf, bool)> {
    let decoded = percent_encoding::percent_decode_str(path)
        .decode_utf8()
        .ok()?;
    let (relative, trailing_slash) = validate_relative_segments(&decoded)?;
    Some((relative.to_path_buf(), trailing_slash))
}

pub fn safe_relative_path(path: &str) -> Option<PathBuf> {
    safe_relative_path_with_slash(path).map(|(path, _)| path)
}

#[cfg(unix)]
fn open_at(
    root: &File,
    relative: &Path,
    require_dir: bool,
    protected: &ProtectedPaths,
) -> io::Result<File> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
    };

    let mut directory = root.try_clone()?;
    let check_dirs = protected.has_dir_protection();
    if check_dirs && protected.contains_metadata(&directory.metadata()?) {
        return Err(io::Error::new(io::ErrorKind::NotFound, "protected path"));
    }
    let components = relative.components().collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path escapes static root",
            ));
        };
        let name = CString::new(name.as_bytes())?;
        let is_dir_step = index + 1 < components.len() || require_dir;
        let flags = libc::O_RDONLY
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | if is_dir_step {
                libc::O_DIRECTORY
            } else {
                libc::O_NONBLOCK
            };
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        directory = unsafe { File::from_raw_fd(fd) };
        if check_dirs && is_dir_step && protected.contains_metadata(&directory.metadata()?) {
            return Err(io::Error::new(io::ErrorKind::NotFound, "protected path"));
        }
    }
    Ok(directory)
}

#[cfg(not(unix))]
fn open_at(
    _root: &File,
    _relative: &Path,
    _require_dir: bool,
    _protected: &ProtectedPaths,
) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "secure file descriptors require Unix",
    ))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn config(root: PathBuf, ttl: u64) -> Config {
        serde_json::from_value(serde_json::json!({
            "http_addr": "127.0.0.1:0",
            "static_cache_ttl_secs": ttl,
            "sites": [{"hosts":["localhost"],"tls":false,"root":root}]
        }))
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn file_globs_walk_only_non_symlink_paths_and_keep_encoded_stars_literal() {
        let base = std::env::temp_dir().join(format!("raddy-file-glob-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(root.join("safe")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        for path in ["safe/x.txt", "safe/*.txt", "safe/name space.txt"] {
            std::fs::write(root.join(path), "ok").unwrap();
        }
        std::fs::write(base.join("outside/hidden.txt"), "hidden").unwrap();
        std::os::unix::fs::symlink(base.join("outside"), root.join("linked")).unwrap();
        std::os::unix::fs::symlink(base.join("outside/hidden.txt"), root.join("safe/link.txt"))
            .unwrap();
        let files = FileLookup::new(&root, &Config::default()).unwrap();
        let paths = |pattern| {
            files
                .candidates(pattern, true)
                .into_iter()
                .map(|(path, _)| path)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            paths("/*/*.txt"),
            ["/safe/*.txt", "/safe/name%20space.txt", "/safe/x.txt"]
        );
        assert_eq!(paths("/safe/%2A.txt"), ["/safe/%2A.txt"]);
        assert_eq!(paths("/safe/%2A.*"), ["/safe/*.txt"]);
        assert!(paths("/%2e%2e/*").is_empty());
        assert_eq!(paths("/sa*/"), ["/safe/"]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn single_range_handles_bounds_and_ignores_unsupported_syntax() {
        for (value, expected) in [
            ("bytes=1-3", 1..4),
            ("bytes=7-", 7..10),
            ("bytes=-2", 8..10),
            ("bytes=0-100", 0..10),
        ] {
            assert!(
                matches!(single_range(value, 10), Some(FileReply::Partial(range)) if range == expected)
            );
        }
        for value in ["bytes=10-", "bytes=-0", "bytes=18446744073709551618-"] {
            assert!(matches!(
                single_range(value, 10),
                Some(FileReply::Status(StatusCode::RANGE_NOT_SATISFIABLE))
            ));
        }
        for value in [
            "bytes=0-1,8-9",
            "items=1-3",
            "bytes=5-1",
            "bytes=+1-",
            "bytes=18446744073709551618-18446744073709551617",
        ] {
            assert!(
                single_range(value, 10).is_none(),
                "expected None for {value}"
            );
        }
    }

    #[test]
    fn etag_matching_handles_quoted_commas_and_weak_tags() {
        let etag = HeaderValue::from_static("\"abc-123\"");
        assert!(etag_matches(&HeaderValue::from_static("*"), &etag, false));
        assert!(etag_matches(
            &HeaderValue::from_static("\"abc-123\""),
            &etag,
            false
        ));
        assert!(etag_matches(
            &HeaderValue::from_static("\"other\", W/\"abc-123\""),
            &etag,
            true
        ));
        assert!(!etag_matches(
            &HeaderValue::from_static("W/\"abc-123\""),
            &etag,
            false
        ));
        // Quoted commas containing * must NEVER trigger wildcard matching.
        assert!(!etag_matches(
            &HeaderValue::from_static("\"a,*,b\""),
            &etag,
            true
        ));
        assert!(!etag_matches(
            &HeaderValue::from_static("\"a,*,b\""),
            &etag,
            false
        ));
        assert!(!etag_matches(
            &HeaderValue::from_static("\"a\", *"),
            &etag,
            true
        ));
    }

    #[tokio::test]
    async fn cache_serves_file_and_sanitizes_paths() {
        let root = std::env::temp_dir().join(format!("raddy-static-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("index.html"), "home").unwrap();
        std::fs::write(root.join("file.txt"), "file").unwrap();
        let config = config(root.clone(), 30);
        let files = StaticFiles::new(&config.sites[0], &config)
            .unwrap()
            .unwrap();
        assert_eq!(files.resolve("/").await.unwrap().length, 4);
        assert_eq!(files.resolve("/file.txt").await.unwrap().length, 4);
        assert_eq!(files.resolve("/file.txt").await.unwrap().length, 4);
        assert_eq!(
            files.resolve("/missing.txt").await.err().unwrap().status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(files.cache.read().unwrap().entries.len(), 2);
        for path in [
            "/../secret",
            "/a/../../secret",
            "/a%2f..%2fsecret",
            "/%00",
            "/./file.txt",
            "/a/./b",
            "/a/%2e/b",
        ] {
            assert!(
                files.resolve(path).await.is_err(),
                "expected error for {path}"
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_cannot_escape_static_root_and_symlink_index_returns_403() {
        use std::os::unix::fs::symlink;

        let root =
            std::env::temp_dir().join(format!("raddy-static-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("secret"), "secret").unwrap();
        symlink("secret", root.join("escape")).unwrap();
        symlink("../secret", root.join("sub/index.html")).unwrap();
        let config = config(root.clone(), 30);
        let files = StaticFiles::new(&config.sites[0], &config)
            .unwrap()
            .unwrap();
        assert_eq!(
            files.resolve("/escape").await.err().unwrap().status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            files.resolve("/sub/").await.err().unwrap().status(),
            StatusCode::FORBIDDEN
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn trailing_slash_redirects_dirs_and_rejects_files() {
        let root = std::env::temp_dir().join(format!("raddy-static-slash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("subdir")).unwrap();
        std::fs::write(root.join("subdir/index.html"), "sub").unwrap();
        std::fs::write(root.join("file.txt"), "hello").unwrap();
        let config = config(root.clone(), 30);
        let files = StaticFiles::new(&config.sites[0], &config)
            .unwrap()
            .unwrap();

        // /subdir without trailing slash -> 301 redirect to /subdir/
        let redirect = files.resolve("/subdir").await.unwrap();
        assert_eq!(redirect.redirect_location(), Some("/subdir/"));
        let reply = redirect.evaluate(&HeaderMap::new(), false);
        assert_eq!(reply.status(), StatusCode::MOVED_PERMANENTLY);
        let headers = redirect.response_headers(&files.response_headers, &reply);
        assert_eq!(headers[header::LOCATION], "/subdir/");

        // //subdir must sanitize to /subdir/ (no open redirect)
        let double_slash = files.resolve("//subdir").await.unwrap();
        assert_eq!(double_slash.redirect_location(), Some("/subdir/"));

        // /subdir/ with trailing slash -> 200 OK serving index.html
        let index = files.resolve("/subdir/").await.unwrap();
        assert_eq!(index.redirect_location(), None);
        assert_eq!(index.length, 3);

        // /file.txt/ with trailing slash on regular file -> 404 Not Found
        assert_eq!(
            files.resolve("/file.txt/").await.err().unwrap().status(),
            StatusCode::NOT_FOUND
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn protected_data_dir_blocks_lazy_creation_and_case_variants() {
        let base = std::env::temp_dir().join(format!("raddy-protected-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real_root = base.join("real-root");
        std::fs::create_dir_all(&real_root).unwrap();
        let linked_root = base.join("linked-root");
        std::os::unix::fs::symlink(&real_root, &linked_root).unwrap();

        // Configure data_dir under the symlinked root BEFORE it exists on disk.
        let data_dir = linked_root.join("raddy-data");
        let mut cfg = config(linked_root.clone(), 30);
        cfg.data_dir = data_dir.clone();
        let files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();
        let lookup = FileLookup::new(&linked_root, &cfg).unwrap();

        // Now lazily create data_dir and a secret key inside it.
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::write(data_dir.join("account.key"), "PRIVATE-KEY").unwrap();

        assert_eq!(
            files
                .resolve("/raddy-data/account.key")
                .await
                .err()
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        // On case-insensitive filesystems (macOS APFS), uppercase variant must also be blocked!
        assert_eq!(
            files
                .resolve("/RADDY-DATA/account.key")
                .await
                .err()
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert!(lookup.candidates("/raddy-data/*", true).is_empty());
        assert!(lookup.candidates("/RADDY-DATA/*", true).is_empty());

        std::fs::remove_dir_all(&base).unwrap();
    }

    #[tokio::test]
    async fn zero_ttl_does_not_cache_or_pin_fds() {
        let root = std::env::temp_dir().join(format!("raddy-static-growth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("file.txt"), "old").unwrap();
        let config = config(root.clone(), 0);
        let files = StaticFiles::new(&config.sites[0], &config)
            .unwrap()
            .unwrap();
        for round in 0..50 {
            std::fs::write(root.join("file.txt"), format!("new-{round}")).unwrap();
            let _ = files.resolve("/file.txt").await.unwrap();
        }
        let cache = files.cache.read().unwrap();
        assert_eq!(cache.entries.len(), 0);
        assert_eq!(cache.open_fds, 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn small_file_body_is_bounded_and_releases_fd() {
        let root = std::env::temp_dir().join(format!("raddy-static-body-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("small.txt"), "old").unwrap();
        std::fs::write(root.join("large.txt"), vec![0; MAX_CACHED_BODY + 1]).unwrap();
        let mut config = config(root.clone(), 30);
        let files = StaticFiles::new(&config.sites[0], &config)
            .unwrap()
            .unwrap();
        let old = files.resolve("/small.txt").await.unwrap();
        assert_eq!(old.body.as_deref(), Some(b"old".as_slice()));
        assert!(
            old.file.is_none(),
            "cached body entry must not pin an OS fd"
        );
        let large = files.resolve("/large.txt").await.unwrap();
        assert!(large.body.is_none());
        assert!(large.file.is_some());
        assert_eq!(files.cache.read().unwrap().open_fds, 1);

        std::fs::write(root.join("replacement.txt"), "new").unwrap();
        std::fs::rename(root.join("replacement.txt"), root.join("small.txt")).unwrap();
        assert!(Arc::ptr_eq(
            &old,
            &files.resolve("/small.txt").await.unwrap()
        ));
        let etag = old.etag.clone();
        {
            let mut cache = files.cache.write().unwrap();
            let key = CacheKey {
                path: PathBuf::from("small.txt"),
                trailing_slash: false,
            };
            let idx = cache.entries[&key];
            let slot = cache.slots[idx].as_mut().unwrap();
            let mut expired = slot.value.without_fd();
            expired.opened_at -= files.ttl;
            slot.value = Arc::new(expired);
        }
        let new = files.resolve("/small.txt").await.unwrap();
        assert_eq!(new.body.as_deref(), Some(b"new".as_slice()));
        assert_ne!(etag, new.etag);
        config.static_cache_entries = 0;
        let files = StaticFiles::new(&config.sites[0], &config)
            .unwrap()
            .unwrap();
        assert!(files.resolve("/small.txt").await.unwrap().body.is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_bounds_open_fds_below_fd_capacity() {
        let root = std::env::temp_dir().join(format!("raddy-static-fds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut cfg = config(root.clone(), 30);
        cfg.static_cache_entries = 64;
        let mut files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();
        Arc::get_mut(&mut files).unwrap().fd_capacity = 4;
        for i in 0..10 {
            std::fs::write(
                root.join(format!("large-{i}.bin")),
                vec![b'x'; MAX_CACHED_BODY + 1],
            )
            .unwrap();
            let _ = files.resolve(&format!("/large-{i}.bin")).await.unwrap();
        }
        let cache = files.cache.read().unwrap();
        assert!(
            cache.open_fds <= 4,
            "open_fds {} exceeded cap 4",
            cache.open_fds
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn zero_ttl_detects_replaced_file() {
        let root =
            std::env::temp_dir().join(format!("raddy-static-refresh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("file.txt"), "old").unwrap();
        let config = config(root.clone(), 0);
        let files = StaticFiles::new(&config.sites[0], &config)
            .unwrap()
            .unwrap();
        let old = files.resolve("/file.txt").await.unwrap();
        std::fs::write(root.join("replacement.txt"), "new-content").unwrap();
        std::fs::rename(root.join("replacement.txt"), root.join("file.txt")).unwrap();
        let new = files.resolve("/file.txt").await.unwrap();
        assert_ne!(old.length, new.length);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn single_flight_deduplicates_concurrent_cache_misses() {
        let root = std::env::temp_dir().join(format!("raddy-static-sf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("hot.txt"), "hot-data").unwrap();
        let cfg = config(root.clone(), 30);
        let files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let files = files.clone();
            tasks.push(tokio::spawn(async move {
                files.resolve("/hot.txt").await.unwrap()
            }));
        }
        let mut first: Option<Arc<CachedFile>> = None;
        for task in tasks {
            let entry = task.await.unwrap();
            assert_eq!(entry.body.as_deref(), Some(b"hot-data".as_slice()));
            if let Some(ref f) = first {
                assert!(
                    Arc::ptr_eq(f, &entry),
                    "single-flight must share one CachedFile"
                );
            } else {
                first = Some(entry);
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn redirect_encodes_backslash_and_preserves_prefix_and_query() {
        let root = std::env::temp_dir().join(format!("raddy-static-bs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bs_dir = root.join(format!("{}evil.com", '\\'));
        std::fs::create_dir_all(&bs_dir).unwrap();
        std::fs::write(bs_dir.join("index.html"), "ok").unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/index.html"), "sub").unwrap();
        let cfg = config(root.clone(), 30);
        let files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();

        let bs = files.resolve(r"/\evil.com").await.unwrap();
        assert_eq!(bs.redirect_location(), Some("/%5Cevil.com/"));

        let sub = files.resolve("/sub").await.unwrap();
        let reply = sub.evaluate(&HeaderMap::new(), false);
        let headers = sub.response_headers_for_request(
            &files.response_headers,
            &reply,
            Some("/app"),
            Some("a=1&b=2"),
        );
        assert_eq!(headers[header::LOCATION], "/app/sub/?a=1&b=2");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn process_wide_fd_budget_shared_across_static_instances() {
        let base = std::env::temp_dir().join(format!("raddy-static-gfd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root_a = base.join("a");
        let root_b = base.join("b");
        std::fs::create_dir_all(&root_a).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();
        for i in 0..5 {
            std::fs::write(
                root_a.join(format!("a-{i}.bin")),
                vec![b'a'; MAX_CACHED_BODY + 1],
            )
            .unwrap();
            std::fs::write(
                root_b.join(format!("b-{i}.bin")),
                vec![b'b'; MAX_CACHED_BODY + 1],
            )
            .unwrap();
        }
        let shared = Arc::new(AtomicUsize::new(0));
        let cfg_a = config(root_a.clone(), 30);
        let cfg_b = config(root_b.clone(), 30);
        let files_a = StaticFiles::new(&cfg_a.sites[0], &cfg_a).unwrap().unwrap();
        let files_b = StaticFiles::new(&cfg_b.sites[0], &cfg_b).unwrap().unwrap();
        {
            let mut ca = files_a.cache.write().unwrap();
            ca.global_fds = shared.clone();
            ca.global_fd_limit = 3;
            let mut cb = files_b.cache.write().unwrap();
            cb.global_fds = shared.clone();
            cb.global_fd_limit = 3;
        }
        for i in 0..5 {
            let _ = files_a.resolve(&format!("/a-{i}.bin")).await.unwrap();
            let _ = files_b.resolve(&format!("/b-{i}.bin")).await.unwrap();
        }
        let total = shared.load(Ordering::Acquire);
        assert!(total <= 3, "global cached FDs {total} exceeded cap 3");
        assert_eq!(
            files_a.cache.read().unwrap().open_fds + files_b.cache.read().unwrap().open_fds,
            total
        );
        drop(files_a);
        drop(files_b);
        assert_eq!(
            shared.load(Ordering::Acquire),
            0,
            "dropping StaticFiles must release all global FD slots"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_for_streaming_refreshes_cache_and_preserves_403_on_symlink() {
        let root = std::env::temp_dir().join(format!("raddy-static-st-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("big.bin"), vec![b'1'; MAX_CACHED_BODY + 10]).unwrap();
        std::fs::write(root.join("secret.txt"), "secret").unwrap();
        let cfg = config(root.clone(), 30);
        let files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();

        let first = files.resolve("/big.bin").await.unwrap();
        assert_eq!(first.length as usize, MAX_CACHED_BODY + 10);

        // Modify in-place: open_for_streaming_checked must update the cache!
        std::fs::write(root.join("big.bin"), vec![b'2'; MAX_CACHED_BODY + 20]).unwrap();
        let (_, refreshed) = files.open_for_streaming_checked(&first).unwrap();
        assert_eq!(refreshed.length as usize, MAX_CACHED_BODY + 20);
        let cached_now = files.resolve("/big.bin").await.unwrap();
        assert_eq!(cached_now.length as usize, MAX_CACHED_BODY + 20);

        // Replace with symlink: open_for_streaming_checked must evict and return 403 Forbidden!
        std::fs::remove_file(root.join("big.bin")).unwrap();
        std::os::unix::fs::symlink("secret.txt", root.join("big.bin")).unwrap();
        let err = files
            .open_for_streaming_checked(&cached_now)
            .err()
            .expect("symlink must fail");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        assert!(files.resolve_cached("/big.bin").is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn lazy_external_data_dir_enables_dir_protection_from_first_request() {
        let base = std::env::temp_dir().join(format!("raddy-static-ext-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let external_data = base.join("nonexistent-data");
        let mut cfg = config(root.clone(), 30);
        cfg.data_dir = external_data.clone();
        let protected = ProtectedPaths::new(&root.canonicalize().unwrap(), &cfg).unwrap();
        // Even though data_dir doesn't exist yet and is outside lexical root,
        // has_dir_protection must be true so open_at checks directory inodes on request #1.
        assert!(protected.has_dir_protection());
        std::fs::create_dir_all(&external_data).unwrap();
        let meta = std::fs::metadata(&external_data).unwrap();
        assert!(protected.contains_metadata(&meta));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn adversarial_protected_paths_and_traversal_corpus() {
        let base = std::env::temp_dir().join(format!("raddy-static-adv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("public/sub")).unwrap();
        std::fs::create_dir_all(root.join("nested")).unwrap();
        std::fs::create_dir_all(root.join("certs")).unwrap();
        std::fs::create_dir_all(root.join("data/acme")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let outside_file = outside.join("secret_outside.txt");
        std::fs::write(&outside_file, "OUTSIDE_SECRET").unwrap();
        std::fs::write(root.join("public/index.html"), "PUBLIC_INDEX").unwrap();
        std::fs::write(root.join("public/sub/index.html"), "SUB_INDEX").unwrap();
        std::fs::write(root.join("public/hello.txt"), "HELLO").unwrap();
        std::fs::write(root.join("Caddyfile"), "PROTECTED_CONFIG").unwrap();
        std::fs::write(root.join("nested/secret.key"), "PROTECTED_KEY").unwrap();
        std::fs::write(root.join("certs/priv.pem"), "PROTECTED_PEM").unwrap();
        std::fs::write(root.join("data/acme/account.key"), "PROTECTED_ACME").unwrap();

        // Backslash-named directory on Unix to exercise redirect encoding against protocol-relative redirects.
        let bs_dir = root.join(format!("{}evil.com", '\\'));
        std::fs::create_dir_all(&bs_dir).unwrap();
        std::fs::write(bs_dir.join("index.html"), "BS_DIR").unwrap();

        // Symlinks pointing outside root and to protected files/dirs.
        std::os::unix::fs::symlink(&outside_file, root.join("escape_link")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("dir_link")).unwrap();
        std::os::unix::fs::symlink(root.join("Caddyfile"), root.join("protected_link")).unwrap();
        std::os::unix::fs::symlink(root.join("data/acme/account.key"), root.join("data_link"))
            .unwrap();

        let mut cfg = config(root.clone(), 30);
        cfg.data_dir = root.join("data");
        cfg.source_files = vec![root.join("Caddyfile"), root.join("nested/secret.key")];
        cfg.sites[0].private_key_file = Some(root.join("certs/priv.pem"));
        let files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();

        let forbidden_or_missing = [
            "/../outside/secret_outside.txt",
            "/..",
            "/..%2foutside/secret_outside.txt",
            "/%2e%2e/outside/secret_outside.txt",
            "/%2E%2e/outside/secret_outside.txt",
            "/public/../../outside/secret_outside.txt",
            "/public/%2e%2e/%2e%2e/outside/secret_outside.txt",
            "/public/.%2e/..%2foutside/secret_outside.txt",
            "/%2e%2e%5coutside/secret_outside.txt",
            "/..%5coutside/secret_outside.txt",
            "/public/hello.txt%00.png",
            "/%00",
            "/public/hello.txt\0",
            "/public/%0d%0a",
            "/%",
            "/%2",
            "/%ZZ",
            "/%c0%af../outside/secret_outside.txt",
            "/%ff%fe",
            "/Caddyfile",
            "/%43addyfile",
            "/nested/secret.key",
            "/nested/%73ecret.key",
            "/certs/priv.pem",
            "/data",
            "/data/",
            "/data/acme/account.key",
            "/%64ata/acme/account.key",
            "/escape_link",
            "/dir_link/secret_outside.txt",
            "/protected_link",
            "/data_link",
            "//Caddyfile",
            "//data/acme/account.key",
            "///etc/passwd",
        ];
        for path in forbidden_or_missing {
            assert!(
                files.resolve(path).await.is_err(),
                "adversarial path must be rejected: {path:?}"
            );
            assert!(
                files.resolve_cached(path).is_none(),
                "adversarial path must not hit cache: {path:?}"
            );
        }

        // Double-slash directory request must normalize redirect to single leading `/` (never `//`).
        let dbl_dir = files.resolve("//public").await.unwrap();
        assert_eq!(dbl_dir.redirect_location(), Some("/public/"));

        // Case-insensitive protection on macOS (APFS/HFS+).
        #[cfg(target_os = "macos")]
        for path in [
            "/CADDYFILE",
            "/caddyfile",
            "/DATA/acme/account.key",
            "/DaTa",
        ] {
            assert!(
                files.resolve(path).await.is_err(),
                "case-folded protected path must be rejected on macOS: {path:?}"
            );
        }

        // Backslash directory redirect must never emit raw backslash or protocol-relative `//`.
        let bs = files.resolve(r"/\evil.com").await.unwrap();
        let loc = bs.redirect_location().expect("directory redirect");
        assert!(loc.starts_with('/') && !loc.starts_with("//"), "{loc:?}");
        assert!(!loc.contains('\\') && !loc.contains('\r') && !loc.contains('\n'));
        assert_eq!(loc, "/%5Cevil.com/");

        // Deterministic PRNG corpus of 300 adversarial paths: zero panics, zero protected/outside leaks,
        // and safe redirect locations.
        let tokens = [
            "/",
            "//",
            "..",
            ".",
            "%2e",
            "%2E",
            "%2f",
            "%2F",
            "%5c",
            "%5C",
            "%00",
            "\\",
            "Caddyfile",
            "CADDYFILE",
            "data",
            "DATA",
            "acme",
            "account.key",
            "secret.key",
            "priv.pem",
            "public",
            "sub",
            "hello.txt",
            "escape_link",
            "dir_link",
            "protected_link",
            "data_link",
            "evil.com",
            "%ZZ",
            "%2",
            "%c0%af",
            "\r\n",
        ];
        let mut seed: u64 = 0x57A7_1C00_F00D_CAFE;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..300 {
            let depth = (next_u64() % 6) as usize + 1;
            let mut candidate = String::with_capacity(64);
            if next_u64() % 5 != 0 {
                candidate.push('/');
            }
            for i in 0..depth {
                if i > 0 && next_u64() % 3 != 0 {
                    candidate.push('/');
                }
                let tok = tokens[(next_u64() as usize) % tokens.len()];
                candidate.push_str(tok);
            }
            let _ = files.resolve_cached(&candidate);
            if let Ok(entry) = files.resolve(&candidate).await {
                if let Some(loc) = entry.redirect_location() {
                    assert!(
                        loc.starts_with('/') && !loc.starts_with("//"),
                        "unsafe redirect {loc:?} for {candidate:?}"
                    );
                    assert!(
                        !loc.contains('\\') && !loc.contains('\r') && !loc.contains('\n'),
                        "unsafe redirect chars {loc:?} for {candidate:?}"
                    );
                } else if let Some(body) = &entry.body {
                    assert!(
                        !body.starts_with(b"OUTSIDE_") && !body.starts_with(b"PROTECTED_"),
                        "leaked protected/outside content via {candidate:?}"
                    );
                }
            }
        }

        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn high_concurrency_single_flight_expiring_cache_stampede() {
        let root = std::env::temp_dir().join(format!("raddy-static-stamp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("hot.txt"), "v1-payload").unwrap();
        std::fs::write(root.join("big.bin"), vec![b'X'; MAX_CACHED_BODY + 128]).unwrap();

        // TTL = 1s so we can test genuine concurrent expiration stampede cleanly.
        let cfg = config(root.clone(), 1);
        let files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();

        const WORKERS: usize = 64;

        // Wave 1: 64 concurrent tasks hit cold `/hot.txt` simultaneously.
        let barrier = Arc::new(tokio::sync::Barrier::new(WORKERS));
        let mut handles = Vec::with_capacity(WORKERS);
        for _ in 0..WORKERS {
            let files = files.clone();
            let barrier = barrier.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                files.resolve("/hot.txt").await.unwrap()
            }));
        }
        let mut first_v1: Option<Arc<CachedFile>> = None;
        for h in handles {
            let entry = h.await.unwrap();
            assert_eq!(entry.body.as_deref(), Some(b"v1-payload".as_slice()));
            if let Some(ref f) = first_v1 {
                assert!(Arc::ptr_eq(f, &entry), "cold stampede must coalesce");
            } else {
                first_v1 = Some(entry);
            }
        }
        assert!(files.inflight.lock().unwrap().is_empty());

        // Wait for TTL expiry and atomically update content on disk.
        tokio::time::sleep(Duration::from_millis(1050)).await;
        std::fs::write(root.join("hot.txt"), "v2-updated-payload").unwrap();

        // Wave 2: 64 concurrent tasks hit the expired `/hot.txt`, plus 16 hitting `/big.bin` and 16 hitting `/missing.txt`.
        let total = WORKERS + 32;
        let barrier2 = Arc::new(tokio::sync::Barrier::new(total));
        let mut hot_handles = Vec::with_capacity(WORKERS);
        for _ in 0..WORKERS {
            let files = files.clone();
            let barrier2 = barrier2.clone();
            hot_handles.push(tokio::spawn(async move {
                barrier2.wait().await;
                files.resolve("/hot.txt").await.unwrap()
            }));
        }
        let mut big_handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let files = files.clone();
            let barrier2 = barrier2.clone();
            big_handles.push(tokio::spawn(async move {
                barrier2.wait().await;
                files.resolve("/big.bin").await.unwrap()
            }));
        }
        let mut miss_handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let files = files.clone();
            let barrier2 = barrier2.clone();
            miss_handles.push(tokio::spawn(async move {
                barrier2.wait().await;
                files.resolve("/missing.txt").await
            }));
        }

        let mut first_v2: Option<Arc<CachedFile>> = None;
        for h in hot_handles {
            let entry = h.await.unwrap();
            assert_eq!(
                entry.body.as_deref(),
                Some(b"v2-updated-payload".as_slice())
            );
            if let Some(ref f) = first_v2 {
                assert!(
                    Arc::ptr_eq(f, &entry),
                    "expired stampede must coalesce onto one refreshed entry"
                );
            } else {
                first_v2 = Some(entry);
            }
        }
        for h in big_handles {
            let entry = h.await.unwrap();
            assert_eq!(entry.length as usize, MAX_CACHED_BODY + 128);
        }
        for h in miss_handles {
            assert!(matches!(h.await.unwrap(), Err(StaticError::NotFound)));
        }
        assert!(
            files.inflight.lock().unwrap().is_empty(),
            "inflight map must be empty after stampede"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn static_cache_metrics_track_hits_and_misses() {
        let root = std::env::temp_dir().join(format!("raddy-static-met-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("m.txt"), "metrics").unwrap();

        let cfg = config(root.clone(), 30);
        let files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();
        let metrics = crate::metrics::global();

        let misses_before = metrics.total_static_misses.load(Ordering::Relaxed);
        let hits_before = metrics.total_static_hits.load(Ordering::Relaxed);

        assert!(files.resolve_cached("/m.txt").is_none());
        let _ = files.resolve("/m.txt").await.unwrap();
        assert!(
            metrics.total_static_misses.load(Ordering::Relaxed) > misses_before,
            "cold resolve must increment total_static_misses"
        );

        assert!(files.resolve_cached("/m.txt").is_some());
        let _ = files.resolve("/m.txt").await.unwrap();
        assert!(
            metrics.total_static_hits.load(Ordering::Relaxed) >= hits_before + 2,
            "cached resolves must increment total_static_hits"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn expired_deleted_file_evicts_cached_fd_and_recreated_data_dir_stays_protected() {
        let root =
            std::env::temp_dir().join(format!("raddy-static-evict-datadir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let data_dir = root.join("raddy-data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let big_path = root.join("big.bin");
        std::fs::write(&big_path, vec![b'X'; MAX_CACHED_BODY + 128]).unwrap();

        let mut cfg = config(root.clone(), 0);
        cfg.data_dir = data_dir.clone();
        cfg.static_cache_ttl_secs = 1;
        let files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();

        // 1. Prime large file FD in cache, then unlink it and wait for TTL expiry.
        let _ = files.resolve("/big.bin").await.unwrap();
        assert_eq!(files.cache.read().unwrap().entries.len(), 1);
        std::fs::remove_file(&big_path).unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(matches!(
            files.resolve("/big.bin").await,
            Err(StaticError::NotFound)
        ));
        assert!(
            files.cache.read().unwrap().entries.is_empty(),
            "expired deleted file must be evicted on open() failure so its FD is released"
        );

        // 2. Recreate data_dir with a new inode and verify ProtectedPaths::contains_metadata refreshes.
        let old_meta = std::fs::metadata(&data_dir).unwrap();
        assert!(files.protected.contains_metadata(&old_meta));
        std::fs::remove_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let new_meta = std::fs::metadata(&data_dir).unwrap();
        assert!(
            files.protected.contains_metadata(&new_meta),
            "recreated data_dir must still match contains_metadata after inode change"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn caches_64k_and_128k_bodies_within_bounded_global_budget_and_refunds_on_drop() {
        let root =
            std::env::temp_dir().join(format!("raddy-static-body-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let data_64k = vec![b'A'; 64 * 1024];
        let data_128k = vec![b'B'; 128 * 1024];
        let data_192k = vec![b'C'; 192 * 1024];
        std::fs::write(root.join("f64k.bin"), &data_64k).unwrap();
        std::fs::write(root.join("f128k.bin"), &data_128k).unwrap();
        std::fs::write(root.join("f192k.bin"), &data_192k).unwrap();

        let cfg = config(root.clone(), 60);
        let shared_budget = Arc::new(AtomicUsize::new(0));
        let files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();
        {
            let mut cache = files.cache.write().unwrap();
            cache.global_body_bytes = shared_budget.clone();
            cache.global_body_limit = 160 * 1024;
        }

        // 64 KiB file fits inside MAX_CACHED_BODY (128 KiB) and 160 KiB budget, releasing FD.
        let f64 = files.resolve("/f64k.bin").await.unwrap();
        assert_eq!(f64.body.as_ref().map(Bytes::len), Some(64 * 1024));
        assert!(f64.file.is_none());
        assert_eq!(shared_budget.load(Ordering::Acquire), 64 * 1024);

        // 128 KiB file exceeds remaining 96 KiB -> evicts 64 KiB cached body and fits in 160 KiB.
        let f128 = files.resolve("/f128k.bin").await.unwrap();
        assert_eq!(f128.body.as_ref().map(Bytes::len), Some(128 * 1024));
        assert!(f128.file.is_none());
        assert_eq!(shared_budget.load(Ordering::Acquire), 128 * 1024);

        // 192 KiB file exceeds MAX_CACHED_BODY -> never cached in memory.
        let f192 = files.resolve("/f192k.bin").await.unwrap();
        assert!(f192.body.is_none());
        assert_eq!(shared_budget.load(Ordering::Acquire), 128 * 1024);

        // If external peer holds the entire budget, new <=128 KiB entries skip caching body
        // instead of exceeding the global cap.
        shared_budget.fetch_add(32 * 1024, Ordering::AcqRel);
        // Now used == 160 KiB (128 KiB local + 32 KiB external).
        // Evicting local 128 KiB leaves 128 KiB free so 64 KiB fits; if external uses all 160 KiB:
        drop(files);
        assert_eq!(
            shared_budget.load(Ordering::Acquire),
            32 * 1024,
            "dropping StaticFiles/Cache must refund all local cached_body_bytes"
        );

        let files2 = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();
        {
            let mut cache = files2.cache.write().unwrap();
            cache.global_body_bytes = shared_budget.clone();
            cache.global_body_limit = 64 * 1024; // only 32 KiB remaining after external 32 KiB
        }
        let _ = files2.resolve("/f64k.bin").await.unwrap();
        let cached = files2.resolve_cached("/f64k.bin").unwrap();
        assert!(
            cached.body.is_none(),
            "cache must strip body when global budget cannot accommodate it"
        );
        assert_eq!(shared_budget.load(Ordering::Acquire), 32 * 1024);
        drop(files2);
        assert_eq!(shared_budget.load(Ordering::Acquire), 32 * 1024);

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn programmatic_config_protects_stream_certificates_without_source_files() {
        let base =
            std::env::temp_dir().join(format!("raddy-static-stream-certs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(root.join("certs")).unwrap();
        let cert_path = root.join("certs/l4.crt");
        let key_path = root.join("certs/l4.key");
        std::fs::write(&cert_path, "PUBLIC_CERT").unwrap();
        std::fs::write(&key_path, "SECRET_L4_PRIVATE_KEY").unwrap();
        std::fs::write(root.join("index.html"), "OK").unwrap();

        let mut cfg = config(root.clone(), 30);
        cfg.source_files.clear();
        cfg.streams.push(crate::config::StreamConfig {
            listen: "127.0.0.1:9443".parse().unwrap(),
            mode: crate::config::StreamMode::TlsTerminate,
            routes: vec![crate::config::StreamRouteConfig {
                sni: Some("*".to_owned()),
                upstreams: vec!["127.0.0.1:8080".to_owned()],
                ..crate::config::StreamRouteConfig::default()
            }],
            certificates: vec![crate::config::CertificateFilePair {
                certificate_file: cert_path,
                private_key_file: key_path,
            }],
            tls_alpn: Vec::new(),
            connect_timeout_secs: 5,
            idle_timeout_secs: 60,
            handshake_timeout_secs: 10,
            max_handshake_bytes: 16384,
            tls_internal: false,
            tls_on_demand: false,
            tls_acme: false,
            dns_provider: None,
            max_sessions: crate::config::DEFAULT_UDP_MAX_SESSIONS,
        });

        let files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();
        assert!(files.resolve("/index.html").await.is_ok());
        assert!(
            files.resolve("/certs/l4.key").await.is_err(),
            "stream private key must be protected even without source_files"
        );
        assert!(
            files.resolve("/certs/l4.crt").await.is_err(),
            "stream certificate must be protected even without source_files"
        );

        std::fs::remove_dir_all(&base).unwrap();
    }

    #[tokio::test]
    async fn ordered_response_headers_and_trailing_slash_file_lookup_and_effective_data_dir() {
        let base =
            std::env::temp_dir().join(format!("raddy-static-m17-l09-h07-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(root.join("state/acme")).unwrap();
        std::fs::write(root.join("app.js"), "console.log(1);").unwrap();
        std::fs::write(root.join("index.html"), "SPA").unwrap();
        std::fs::write(root.join("state/acme/account.key"), "SECRET_ACME_KEY").unwrap();

        let mut cfg = config(root.clone(), 30);
        cfg.data_dir = root.join("state");
        cfg.data_dir_explicit = true;
        cfg.sites[0]
            .response_headers
            .insert("X-Custom".to_owned(), "from-map".to_owned());
        cfg.sites[0].response_headers_ordered = vec![
            ("X-Custom".to_owned(), "first".to_owned()),
            ("x-custom".to_owned(), "override".to_owned()),
            ("X-Ordered-Only".to_owned(), "present".to_owned()),
        ];

        let files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();
        let custom_vals: Vec<_> = files
            .response_headers
            .get_all("x-custom")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(custom_vals, vec!["override"]);
        assert_eq!(files.response_headers["x-ordered-only"], "present");

        // H-07: effective data_dir inside webroot is protected from both StaticFiles and FileLookup
        assert!(files.resolve("/state/acme/account.key").await.is_err());
        let lookup = FileLookup::new(&root, &cfg).unwrap();
        assert!(
            lookup
                .candidates("/state/acme/account.key", true)
                .is_empty()
        );

        // L-09: `/app.js/` and `/app.js%2F` must NOT match regular file `app.js` in FileLookup
        assert_eq!(lookup.candidates("/app.js", true).len(), 1);
        assert!(lookup.candidates("/app.js/", true).is_empty());
        assert!(lookup.candidates("/app.js/", false).is_empty());
        assert!(lookup.candidates("/app.js%2F", true).is_empty());
        assert!(lookup.candidates("/app.js%2F", false).is_empty());
        assert!(lookup.candidates("/*.js%2F", false).is_empty());
        // Real directory still matches trailing slash (raw and percent-encoded)
        assert_eq!(lookup.candidates("/sub/", false).len(), 1);
        assert_eq!(lookup.candidates("/sub%2F", false).len(), 1);

        std::fs::remove_dir_all(&base).unwrap();
    }

    #[tokio::test]
    async fn file_lookup_and_static_files_match_caret_negated_classes_and_escaped_literals() {
        let base =
            std::env::temp_dir().join(format!("raddy-static-l02-glob-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(root.join("pages")).unwrap();
        std::fs::create_dir_all(root.join("files")).unwrap();
        std::fs::write(root.join("pages/_draft.html"), "DRAFT").unwrap();
        std::fs::write(root.join("pages/about.html"), "ABOUT").unwrap();
        std::fs::write(root.join("files/literal[1].txt"), "BRACKET_LITERAL").unwrap();
        std::fs::write(root.join("files/literal1.txt"), "PLAIN_DIGIT").unwrap();

        let cfg = config(root.clone(), 30);
        let files = StaticFiles::new(&cfg.sites[0], &cfg).unwrap().unwrap();
        let lookup = FileLookup::new(&root, &cfg).unwrap();

        // 1) `[^_]*` negated character class must behave identically to `[!_]*` (exclude `_draft.html`, match `about.html`).
        let caret_matches: Vec<String> = lookup
            .candidates("/pages/[^_]*", true)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        let bang_matches: Vec<String> = lookup
            .candidates("/pages/[!_]*", true)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(caret_matches, vec!["/pages/about.html".to_owned()]);
        assert_eq!(caret_matches, bang_matches);
        let resolved_about = files.resolve(&caret_matches[0]).await.unwrap();
        assert_eq!(resolved_about.body.as_deref(), Some(b"ABOUT".as_slice()));

        // 2) `\x` escaped literals (e.g. `/files/literal\[1\].txt`) must match literal `literal[1].txt`
        //    and NOT `literal1.txt`.
        let escaped_matches: Vec<String> = lookup
            .candidates(r"/files/literal\[1\].txt", true)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(
            escaped_matches,
            vec!["/files/literal[1].txt".to_owned()],
            "L-02: escaped \\[1\\].txt must match literal[1].txt"
        );
        let resolved_bracket = files.resolve(&escaped_matches[0]).await.unwrap();
        assert_eq!(
            resolved_bracket.body.as_deref(),
            Some(b"BRACKET_LITERAL".as_slice())
        );

        // Incomplete trailing backslash must fail cleanly without matching anything.
        assert!(lookup.candidates(r"/files/trailing\", true).is_empty());

        // 3) F3-05: Percent-encoded `%5D` (`]`), `%21` (`!`), `%5E` (`^`), and `%2D` (`-`) inside `[...]`
        //    must act purely as literal class members without prematurely closing `[...]`, negating the
        //    class, or forming unintended `a-z` ranges! Also `//pages/about.html` normalizes to `/pages/about.html`.
        std::fs::write(root.join("files/tag-].txt"), b"RBRACKET").unwrap();
        std::fs::write(root.join("files/tag-!.txt"), b"BANG").unwrap();
        std::fs::write(root.join("files/tag-^.txt"), b"CARET").unwrap();
        std::fs::write(root.join("files/tag--.txt"), b"HYPHEN").unwrap();
        std::fs::write(root.join("files/tag-m.txt"), b"MIDDLE").unwrap();

        let rbracket_hit: Vec<String> = lookup
            .candidates("/files/tag-[a%5Db].txt", true)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(
            rbracket_hit,
            vec!["/files/tag-].txt".to_owned()],
            "F3-05: %5D inside [...] must match literal ']' without closing class early"
        );

        let bang_hit: Vec<String> = lookup
            .candidates("/files/tag-[%21].txt", true)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(
            bang_hit,
            vec!["/files/tag-!.txt".to_owned()],
            "F3-05: %21 inside [...] must match literal '!' without negating class"
        );

        let caret_lit_hit: Vec<String> = lookup
            .candidates("/files/tag-[%5Ea].txt", true)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(
            caret_lit_hit,
            vec!["/files/tag-^.txt".to_owned()],
            "F3-05: %5E inside [...] must match literal '^' without negating class"
        );

        let hyphen_lit_hit: Vec<String> = lookup
            .candidates("/files/tag-[a%2Dz].txt", true)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(
            hyphen_lit_hit,
            vec!["/files/tag--.txt".to_owned()],
            "F3-05: %2D inside [a%2Dz] must match literal '-', NOT range a..=z ('tag-m.txt')"
        );

        let double_slash: Vec<String> = lookup
            .candidates("//pages/about.html", true)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(double_slash, vec!["/pages/about.html".to_owned()]);

        std::fs::remove_dir_all(&base).unwrap();
    }
}
