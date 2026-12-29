//! Running programs, their open ports and files, read straight from the macOS kernel.
//!
//! Only the files of this folder have `unsafe` code. Each block calls one system function with a buffer
//! this file owns, and trusts only the length the kernel returned.
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString, OsStr, c_char, c_int, c_void};
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Process {
    pub pid: i32,
    pub path: PathBuf,
}

/// The other end of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Remote {
    pub address: IpAddr,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Listener {
    pub address: IpAddr,
    pub port: u16,
}

pub fn running() -> Vec<Process> {
    pids().into_iter().filter_map(|pid| Some(Process { pid, path: path_of(pid)? })).collect()
}

/// The number of every running program. Fast enough to be called a thousand times per second.
pub fn pids() -> Vec<i32> {
    // SAFETY: a null buffer of size 0 only asks how many processes exist.
    let expected = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    // Room for programs that start between the two calls.
    let mut pids = vec![0 as c_int; usize::try_from(expected).unwrap_or(0) + 256];
    let size = c_int::try_from(size_of_val(pids.as_slice())).unwrap_or(c_int::MAX);
    // SAFETY: `pids` is valid for writes of `size` bytes.
    let found = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), size) };
    pids.truncate(usize::try_from(found).unwrap_or(0));
    pids.retain(|pid| *pid > 0);
    pids
}

/// All that this program has written to files since it started. `None` for programs of another user.
pub fn bytes_written(pid: i32) -> Option<u64> {
    let mut usage = MaybeUninit::<libc::rusage_info_v4>::zeroed();
    // SAFETY: `usage` has the size and the layout that this version of the question fills.
    let answer = unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, usage.as_mut_ptr().cast()) };
    // SAFETY: made of plain numbers, all set to zero above and filled on success.
    (answer == 0).then(|| unsafe { usage.assume_init() }.ri_logical_writes)
}

pub fn path_of(pid: i32) -> Option<PathBuf> {
    let mut buffer = [0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buffer` is valid for writes of its own length.
    let length = unsafe { libc::proc_pidpath(pid, buffer.as_mut_ptr().cast::<c_void>(), buffer.len() as u32) };
    let length = usize::try_from(length).ok().filter(|length| *length > 0)?;
    Some(PathBuf::from(OsStr::from_bytes(buffer.get(..length)?)))
}

/// Layout of `struct socket_fdinfo` in Apple's <sys/proc_info.h>, measured with `offsetof`.
mod layout {
    pub const SIZE: usize = 792;
    pub const KIND: usize = 256;
    pub const REMOTE_PORT: usize = 264;
    pub const LOCAL_PORT: usize = 268;
    pub const IP_VERSION: usize = 288;
    pub const REMOTE_ADDRESS: usize = 296;
    pub const LOCAL_ADDRESS: usize = 312;
    pub const TCP_STATE: usize = 344;

    pub const KIND_INTERNET: i32 = 1;
    pub const KIND_TCP: i32 = 2;
    pub const STATE_LISTEN: i32 = 1;
    pub const STATE_CONNECTED: i32 = 4;
    pub const IPV6: u8 = 2;
}

/// Layout of `struct vnode_fdinfowithpath`, measured the same way.
mod file_layout {
    pub const SIZE: usize = 1200;
    pub const OPEN_FLAGS: usize = 0;
    pub const PATH: usize = 176;

    pub const FOR_WRITING: u32 = 2;
}

/// Layout of `struct pipe_fdinfo`, measured the same way.
mod pipe_layout {
    pub const SIZE: usize = 184;
    pub const THIS_END: usize = 160;
    pub const OTHER_END: usize = 168;
}

const LIST_DESCRIPTORS: c_int = 1;
const FILE_INFO: c_int = 2;
const SOCKET_INFO: c_int = 3;
const PIPE_INFO: c_int = 6;
const DESCRIPTOR_SIZE: usize = 8;
const TYPE_FILE: u32 = 1;
const TYPE_SOCKET: u32 = 2;

/// Ports on which this program waits for connections. Empty for programs of another user.
pub fn listeners(pid: i32) -> Vec<Listener> {
    let mut listeners: Vec<Listener> = Vec::new();
    for descriptor in descriptors(pid, TYPE_SOCKET) {
        if let Some(info) = descriptor_info::<{ layout::SIZE }>(pid, descriptor, SOCKET_INFO)
            && let Some(listener) = read_listener(&info)
            && !listeners.contains(&listener)
        {
            listeners.push(listener);
        }
    }
    listeners
}

/// Who this program is connected to right now. Empty for programs of another user.
pub fn connections(pid: i32) -> Vec<Remote> {
    let sockets = descriptors(pid, TYPE_SOCKET).into_iter();
    let remotes = sockets
        .filter_map(|descriptor| read_remote(&descriptor_info::<{ layout::SIZE }>(pid, descriptor, SOCKET_INFO)?));
    let mut remotes: Vec<Remote> = remotes.collect();
    remotes.sort_unstable();
    remotes.dedup();
    remotes
}

/// Files this program holds open for writing right now. Empty for programs of another user.
pub fn files_being_written(pid: i32) -> Vec<PathBuf> {
    files_with(pid, file_layout::FOR_WRITING)
}

/// Every file this program holds open right now.
pub fn files_open(pid: i32) -> Vec<PathBuf> {
    files_with(pid, 0)
}

fn files_with(pid: i32, wanted: u32) -> Vec<PathBuf> {
    descriptors(pid, TYPE_FILE)
        .into_iter()
        .filter_map(|descriptor| {
            let info = descriptor_info::<{ file_layout::SIZE }>(pid, descriptor, FILE_INFO)?;
            let flags = u32::from_ne_bytes(read(&info, file_layout::OPEN_FLAGS)?);
            let path = info.get(file_layout::PATH..)?.split(|byte| *byte == 0).next()?;
            (flags & wanted == wanted && !path.is_empty()).then(|| PathBuf::from(OsStr::from_bytes(path)))
        })
        .collect()
}

/// The pipes a program reads by default and writes to by default. The number is the same on both sides.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ends {
    pub input: Option<u64>,
    pub output: Option<u64>,
}

/// Empty for a program that uses no pipe, or that ended.
pub fn pipe_ends(pid: i32) -> Ends {
    let pipe = |descriptor: c_int, at: usize| {
        let info = descriptor_info::<{ pipe_layout::SIZE }>(pid, descriptor, PIPE_INFO)?;
        read(&info, at).map(u64::from_ne_bytes).filter(|number| *number != 0)
    };
    Ends { input: pipe(0, pipe_layout::THIS_END), output: pipe(1, pipe_layout::OTHER_END) }
}

/// Files named on the command line of this program, as full paths. A tool called by a script lives a
/// few milliseconds, too short to be seen with a file open.
pub fn files_named(pid: i32) -> Vec<PathBuf> {
    let Some(arguments) = arguments(pid) else { return Vec::new() };
    let named = |argument: &&[u8]| !argument.is_empty() && !argument.starts_with(b"-");
    let mut named = arguments.iter().map(Vec::as_slice).filter(named).peekable();
    if named.peek().is_none() {
        return Vec::new();
    }
    let folder = current_folder(pid).unwrap_or_default();
    // Joining a full path keeps it as it is.
    named.map(|argument| folder.join(OsStr::from_bytes(argument))).collect()
}

/// The command line, without the program's own name. Hostile text.
pub fn command_line(pid: i32) -> Vec<String> {
    let arguments = arguments(pid).unwrap_or_default();
    arguments.iter().map(|argument| String::from_utf8_lossy(argument).into_owned()).collect()
}

/// The libraries this program was told to load into itself. Empty for the programs of macOS, which refuse.
pub fn forced_libraries(pid: i32) -> Vec<PathBuf> {
    const NAME: &[u8] = b"DYLD_INSERT_LIBRARIES=";
    let start = start_block(pid).unwrap_or_default();
    let values = start.split(|byte| *byte == 0).filter_map(|text| text.strip_prefix(NAME));
    let paths = values.flat_map(|value| value.split(|byte| *byte == b':')).filter(|path| !path.is_empty());
    paths.map(|path| PathBuf::from(OsStr::from_bytes(path))).collect()
}

/// The arguments, without the program's own name.
fn arguments(pid: i32) -> Option<Vec<Vec<u8>>> {
    read_arguments(&start_block(pid)?)
}

/// What a program received when it started: its path, its arguments, then its environment.
fn start_block(pid: i32) -> Option<Vec<u8>> {
    /// The most macOS accepts for one program.
    const LARGEST: usize = 1024 * 1024;
    let mut name = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size: usize = 0;
    // SAFETY: `name` holds 3 numbers. A null buffer only asks how much room is needed.
    let asked = unsafe { libc::sysctl(name.as_mut_ptr(), 3, std::ptr::null_mut(), &mut size, std::ptr::null_mut(), 0) };
    if asked != 0 {
        return None;
    }
    size = size.min(LARGEST);
    let mut buffer = vec![0_u8; size];
    // SAFETY: `buffer` is valid for writes of `size` bytes, and `size` for the length written.
    let answered = unsafe {
        libc::sysctl(name.as_mut_ptr(), 3, buffer.as_mut_ptr().cast::<c_void>(), &mut size, std::ptr::null_mut(), 0)
    };
    if answered != 0 {
        return None;
    }
    buffer.truncate(size);
    Some(buffer)
}

/// The number of arguments, the program's path, zeros, then each argument ended by a zero.
fn read_arguments(buffer: &[u8]) -> Option<Vec<Vec<u8>>> {
    let count = usize::try_from(i32::from_ne_bytes(read(buffer, 0)?)).ok()?;
    let rest = buffer.get(4..)?;
    let after_path = rest.get(rest.iter().position(|byte| *byte == 0)?..)?;
    let arguments = after_path.get(after_path.iter().position(|byte| *byte != 0)?..)?;
    Some(arguments.split(|byte| *byte == 0).take(count).skip(1).map(<[u8]>::to_vec).collect())
}

/// The folder a program works in. `struct proc_vnodepathinfo` starts with it.
fn current_folder(pid: i32) -> Option<PathBuf> {
    const FOLDERS_INFO: c_int = 9;
    const SIZE: usize = 2352;
    const PATH: usize = 152;
    let mut info = [0_u8; SIZE];
    // SAFETY: `info` is valid for writes of `SIZE` bytes.
    let written =
        unsafe { libc::proc_pidinfo(pid, FOLDERS_INFO, 0, info.as_mut_ptr().cast::<c_void>(), SIZE as c_int) };
    let path = info.get(PATH..)?.split(|byte| *byte == 0).next()?;
    (usize::try_from(written) == Ok(SIZE) && !path.is_empty()).then(|| PathBuf::from(OsStr::from_bytes(path)))
}

fn descriptor_info<const SIZE: usize>(pid: i32, descriptor: c_int, kind: c_int) -> Option<[u8; SIZE]> {
    let mut info = [0_u8; SIZE];
    // SAFETY: `info` is valid for writes of `SIZE` bytes.
    let written =
        unsafe { libc::proc_pidfdinfo(pid, descriptor, kind, info.as_mut_ptr().cast::<c_void>(), SIZE as c_int) };
    (usize::try_from(written) == Ok(SIZE)).then_some(info)
}

fn descriptors(pid: i32, kind: u32) -> Vec<c_int> {
    // SAFETY: a null buffer of size 0 only asks how much room is needed.
    let needed = unsafe { libc::proc_pidinfo(pid, LIST_DESCRIPTORS, 0, std::ptr::null_mut(), 0) };
    let Ok(needed) = usize::try_from(needed) else { return Vec::new() };
    let mut buffer = vec![0_u8; needed + 32 * DESCRIPTOR_SIZE];
    let size = c_int::try_from(buffer.len()).unwrap_or(c_int::MAX);
    // SAFETY: `buffer` is valid for writes of `size` bytes.
    let written = unsafe { libc::proc_pidinfo(pid, LIST_DESCRIPTORS, 0, buffer.as_mut_ptr().cast::<c_void>(), size) };
    buffer.truncate(usize::try_from(written).unwrap_or(0));
    buffer
        .as_chunks::<DESCRIPTOR_SIZE>()
        .0
        .iter()
        .filter(|entry| read(entry.as_slice(), 4).map(u32::from_ne_bytes) == Some(kind))
        .filter_map(|entry| read(entry.as_slice(), 0).map(c_int::from_ne_bytes))
        .collect()
}

/// What macOS knows about a running program. `None` for programs of another user.
fn description(pid: i32) -> Option<libc::proc_bsdinfo> {
    let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = size_of::<libc::proc_bsdinfo>() as c_int;
    // SAFETY: `info` is valid for writes of `size` bytes.
    let written =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, info.as_mut_ptr().cast::<c_void>(), size) };
    // SAFETY: the kernel filled the whole structure, which is made of plain numbers.
    (written == size).then(|| unsafe { info.assume_init() })
}

fn status(pid: i32) -> Option<u32> {
    description(pid).map(|info| info.pbi_status)
}

/// What followed programs did.
#[derive(Debug, Default)]
pub struct News {
    /// One of them started another program.
    pub has_births: bool,
    /// Those that became another program.
    pub changed: Vec<i32>,
}

/// Wakes up as soon as a followed program starts another one, becomes another one, or ends.
pub struct Births {
    queue: OwnedFd,
}

impl Births {
    pub fn new() -> io::Result<Births> {
        // SAFETY: takes nothing. The result is checked before it is used.
        let queue = unsafe { libc::kqueue() };
        if queue < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just opened, and nobody else owns it.
        Ok(Births { queue: unsafe { OwnedFd::from_raw_fd(queue) } })
    }

    /// Returns false when the program already ended.
    pub fn follow(&self, pid: i32) -> bool {
        let Ok(ident) = usize::try_from(pid) else { return false };
        let change = libc::kevent {
            ident,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_CLEAR,
            // macOS stops following a program by itself once its end was announced.
            fflags: libc::NOTE_FORK | libc::NOTE_EXEC | libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: one valid change is read, and no event is written.
        let result = unsafe {
            libc::kevent(self.queue.as_raw_fd(), &raw const change, 1, std::ptr::null_mut(), 0, std::ptr::null())
        };
        result == 0
    }

    /// Waits for news, but never longer than asked.
    pub fn wait(&self, longest: Duration) -> News {
        const MOST: usize = 64;
        let mut events = [const { MaybeUninit::<libc::kevent>::zeroed() }; MOST];
        let limit = libc::timespec {
            tv_sec: libc::time_t::try_from(longest.as_secs()).unwrap_or(1),
            tv_nsec: longest.subsec_nanos().into(),
        };
        // SAFETY: `events` has room for `MOST` events, and `limit` outlives the call.
        let count = unsafe {
            let room = events.as_mut_ptr().cast::<libc::kevent>();
            libc::kevent(self.queue.as_raw_fd(), std::ptr::null(), 0, room, MOST as c_int, &raw const limit)
        };
        let count = usize::try_from(count).unwrap_or(0);
        let mut news = News::default();
        for event in events.iter().take(count) {
            // SAFETY: the kernel filled the first `count` events, which are made of plain numbers.
            let event = unsafe { event.assume_init_read() };
            news.has_births |= event.fflags & libc::NOTE_FORK != 0;
            if event.fflags & libc::NOTE_EXEC != 0 {
                news.changed.extend(i32::try_from(event.ident));
            }
        }
        news
    }
}

/// What no closed room allows: other programs, messages to them, the network, and writing.
const CLOSED: &str = "(version 1)(allow default)(deny network*)(deny process-fork)(deny process-exec*)\
                      (deny mach-lookup)(deny appleevent-send)(deny signal (target others))(deny file-write*)";

/// A path as the sandbox reads it. It compares real paths, without links.
fn quoted(path: &Path) -> Result<String, String> {
    let path = path.to_str().ok_or("a path that is not text")?;
    Ok(format!("\"{}\"", path.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// Closes this process in, for good. It may only write in files starting with these paths.
pub fn confine(writable: &[PathBuf]) -> Result<(), String> {
    let mut profile = CLOSED.to_owned();
    for path in writable {
        let folder = path.parent().and_then(|folder| folder.canonicalize().ok()).ok_or("no folder")?;
        let path = folder.join(path.file_name().ok_or("no name")?);
        profile += &format!("(allow file-write* (prefix {}))", quoted(&path)?);
    }
    close_in(profile)
}

/// The same for the process that reads the list of dangerous sites. It may open encrypted connections, verify
/// their certificates, and write that one file. The files of the owner are out of its reach.
pub fn confine_reader(file: &Path) -> Result<(), String> {
    let folder = file.parent().and_then(|folder| folder.canonicalize().ok()).ok_or("no folder")?;
    let home = super::home().canonicalize().map_err(|error| error.to_string())?;
    let (file, home) = (quoted(&folder.join(file.file_name().ok_or("no name")?))?, quoted(&home)?);
    close_in(format!(
        "{CLOSED}(allow file-write* (prefix {file}))\
         (deny file-read* (subpath {home}) (subpath \"/Users\") (subpath \"/Volumes\"))(allow file-read* (prefix {file}))\
         (allow file-read-metadata)\
         (allow network-outbound (remote tcp \"*:443\") (remote udp \"*:443\")\
          (literal \"/private/var/run/mDNSResponder\"))\
         (allow mach-lookup (global-name \"com.apple.trustd.agent\")\
          (global-name \"com.apple.SystemConfiguration.DNSConfiguration\"))"
    ))
}

/// The same for ClamAV's updater, which this process is about to become. It may also ask for addresses,
/// open encrypted connections, verify their certificates, and write in the folder of its lists.
/// The files of the owner and other disks are out of its reach.
pub fn confine_updater(program: &Path, lists: &Path) -> Result<(), String> {
    let home = super::home().canonicalize().map_err(|error| error.to_string())?;
    let (program, lists, home) = (quoted(program)?, quoted(lists)?, quoted(&home)?);
    close_in(format!(
        "{CLOSED}(allow process-exec* (literal {program}))(allow file-write* (subpath {lists}) (literal \"/dev/null\"))\
         (deny file-read* (subpath {home}) (subpath \"/Users\") (subpath \"/Volumes\"))\
         (allow network-bind (local udp \"*:*\"))(allow network-inbound (local udp \"*:*\"))\
         (allow network-outbound (remote tcp \"*:443\") (remote udp \"*:53\") (remote udp \"localhost:*\")\
          (literal \"/private/var/run/mDNSResponder\"))\
         (allow mach-lookup (global-name \"com.apple.SecurityServer\") (global-name \"com.apple.trustd.agent\")\
          (global-name \"com.apple.system.opendirectoryd.libinfo\")\
          (global-name \"com.apple.SystemConfiguration.DNSConfiguration\"))"
    ))
}

fn close_in(profile: String) -> Result<(), String> {
    unsafe extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, problem: *mut *mut c_char) -> c_int;
        fn sandbox_free_error(problem: *mut c_char);
    }
    let profile = CString::new(profile).map_err(|error| error.to_string())?;
    let mut problem = std::ptr::null_mut();
    // SAFETY: `profile` is a text ended by a zero, and `problem` receives a text to give back below.
    if unsafe { sandbox_init(profile.as_ptr(), 0, &raw mut problem) } == 0 {
        return Ok(());
    }
    if problem.is_null() {
        return Err("macOS refused".to_owned());
    }
    // SAFETY: on failure macOS wrote a text ended by a zero, freed once, here.
    let text = unsafe { CStr::from_ptr(problem) }.to_string_lossy().into_owned();
    unsafe { sandbox_free_error(problem) };
    Err(text)
}

/// Lets every other program of the Mac go first, for the processor and the disk.
pub fn give_way() {
    // SAFETY: takes plain numbers, and only concerns this process.
    unsafe { libc::setpriority(libc::PRIO_DARWIN_PROCESS, 0, libc::PRIO_DARWIN_BG) };
}

/// Gives back to macOS the memory that a large scan no longer uses.
pub fn release_memory() {
    unsafe extern "C" {
        fn malloc_zone_pressure_relief(zone: *mut c_void, goal: usize) -> usize;
    }
    // SAFETY: a null zone means all of them, and 0 means as much as possible. Memory in use is not touched.
    unsafe { malloc_zone_pressure_relief(std::ptr::null_mut(), 0) };
}

/// One precise run of a program. macOS reuses numbers, but never with the same start time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Run {
    pub pid: i32,
    /// Programs started together, such as a script and the tools it calls.
    pub group: i32,
    started: (u64, u64),
}

impl Run {
    /// `None` when the program ended, or belongs to another user.
    pub fn of(pid: i32) -> Option<Run> {
        let info = description(pid)?;
        Some(Run {
            pid,
            group: i32::try_from(info.pbi_pgid).ok()?,
            started: (info.pbi_start_tvsec, info.pbi_start_tvusec),
        })
    }

    /// True while the program is stopped where it was, and can still continue.
    pub fn is_paused(self) -> bool {
        self.is_alive() && status(self.pid) == Some(libc::SSTOP)
    }

    /// Asks the program to leave, so that it can put its things away first.
    pub fn ask_to_leave(self) -> io::Result<()> {
        self.signal(libc::SIGTERM)
    }

    /// Ends the program for good.
    pub fn end(self) -> io::Result<()> {
        self.signal(libc::SIGKILL)
    }

    pub fn is_alive(self) -> bool {
        Run::of(self.pid) == Some(self)
    }

    /// Everything started together with this program.
    pub fn whole_group(self) -> Vec<Run> {
        pids().into_iter().filter_map(Run::of).filter(|run| run.group == self.group).collect()
    }

    /// Stops the program and everything started with it, in one step: a script cannot go on with
    /// another tool. Nothing is lost: `resume` lets each of them continue.
    pub fn pause_group(self) -> io::Result<()> {
        // The script that started the group, or this program, must still be the one that was seen.
        let same_group = self.is_alive() || Run::of(self.group).is_some_and(|leader| leader.group == self.group);
        // 0 and 1 have a special meaning for `kill`: this very group, and every program.
        if self.group <= 1 || !same_group {
            return Err(io::ErrorKind::NotFound.into());
        }
        // SAFETY: `kill` takes two numbers and touches no memory of this program.
        if unsafe { libc::kill(-self.group, libc::SIGSTOP) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }

    pub fn resume(self) -> io::Result<()> {
        self.signal(libc::SIGCONT)
    }

    fn signal(self, signal: c_int) -> io::Result<()> {
        if self.pid <= 1 || !self.is_alive() {
            return Err(io::ErrorKind::NotFound.into());
        }
        // SAFETY: same as above.
        if unsafe { libc::kill(self.pid, signal) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }
}

/// Does `farewell` before a polite end: Control-C, the end of the session, or macOS stopping the app.
/// To be called before any other thread starts, because each thread keeps the rules of its parent.
pub fn before_leaving(farewell: impl FnOnce() + Send + 'static) {
    let mut signals = MaybeUninit::<libc::sigset_t>::zeroed();
    // SAFETY: `signals` is valid for writes, and emptied before it is read.
    let signals = unsafe {
        libc::sigemptyset(signals.as_mut_ptr());
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::sigaddset(signals.as_mut_ptr(), signal);
        }
        signals.assume_init()
    };
    // SAFETY: reads `signals`, and asks for nothing back.
    unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &raw const signals, std::ptr::null_mut()) };
    std::thread::spawn(move || {
        let mut signal = 0;
        // SAFETY: both live as long as the call.
        if unsafe { libc::sigwait(&raw const signals, &raw mut signal) } != 0 {
            return;
        }
        farewell();
        // The end that was asked for, as if nobody had waited: macOS must know why Ronde left.
        // SAFETY: gives this thread its usual rules back, then sends it a signal that ends this process.
        unsafe {
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const signals, std::ptr::null_mut());
            libc::raise(signal);
        }
    });
}

/// Makes a pipe with a name. Whoever opens one waits until somebody opens the other end.
pub fn make_pipe(path: &Path) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `path` ends with a zero byte. Only the owner may open the pipe.
    if unsafe { libc::mkfifo(path.as_ptr(), 0o600) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// The Finder no longer shows this file. Programs still see it.
pub fn hide(path: &Path) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `path` ends with a zero byte.
    if unsafe { libc::chflags(path.as_ptr(), libc::UF_HIDDEN) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// A note macOS or a program attached to a file. Hostile content. `None` when there is none, or a very long one.
pub fn attribute(path: &Path, name: &CStr) -> Option<Vec<u8>> {
    const LARGEST: usize = 64 * 1024;
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut note = vec![0_u8; LARGEST];
    // SAFETY: both names end with a zero byte, and `note` is valid for writes of its own length.
    let length = unsafe {
        let room = note.as_mut_ptr().cast::<c_void>();
        libc::getxattr(path.as_ptr(), name.as_ptr(), room, LARGEST, 0, libc::XATTR_NOFOLLOW)
    };
    note.truncate(usize::try_from(length).ok()?);
    Some(note)
}

/// Bytes an ordinary program can still write on the disk that holds this folder.
pub fn free_space(folder: &Path) -> Option<u64> {
    let folder = CString::new(folder.as_os_str().as_bytes()).ok()?;
    let mut info = MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `folder` ends with a zero byte, and `info` is valid for writes of its own size.
    if unsafe { libc::statvfs(folder.as_ptr(), info.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the call succeeded, so the structure of plain numbers is filled.
    let info = unsafe { info.assume_init() };
    u64::from(info.f_bavail).checked_mul(info.f_frsize)
}

/// True for a disk of this Mac that is opened at this very place, and that programs may write to.
pub fn is_writable_disk(place: &Path) -> bool {
    let Ok(name) = CString::new(place.as_os_str().as_bytes()) else { return false };
    let mut info = MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `name` ends with a zero byte, and `info` is valid for writes of its own size.
    if unsafe { libc::statfs(name.as_ptr(), info.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: the call succeeded, so the structure of plain numbers is filled.
    let info = unsafe { info.assume_init() };
    let has = |flag: c_int| info.f_flags & flag.cast_unsigned() != 0;
    // SAFETY: the kernel ends this name with a zero byte, inside its array.
    let opened_at = unsafe { CStr::from_ptr(info.f_mntonname.as_ptr()) };
    opened_at == name.as_c_str() && has(libc::MNT_LOCAL) && !has(libc::MNT_RDONLY) && !has(libc::MNT_DONTBROWSE)
}

fn read<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at + N)?.try_into().ok()
}

fn read_listener(info: &[u8]) -> Option<Listener> {
    let tcp = i32::from_ne_bytes(read(info, layout::KIND)?) == layout::KIND_TCP;
    let listening = i32::from_ne_bytes(read(info, layout::TCP_STATE)?) == layout::STATE_LISTEN;
    if !tcp || !listening {
        return None;
    }
    let (address, port) = read_end(info, layout::LOCAL_ADDRESS, layout::LOCAL_PORT)?;
    Some(Listener { address, port })
}

/// A TCP connection, or a UDP one with a fixed other end, as browsers use.
fn read_remote(info: &[u8]) -> Option<Remote> {
    let kind = i32::from_ne_bytes(read(info, layout::KIND)?);
    let connected = i32::from_ne_bytes(read(info, layout::TCP_STATE)?) == layout::STATE_CONNECTED;
    if kind != layout::KIND_INTERNET && !(kind == layout::KIND_TCP && connected) {
        return None;
    }
    let (address, port) = read_end(info, layout::REMOTE_ADDRESS, layout::REMOTE_PORT)?;
    (port != 0 && !address.is_unspecified()).then_some(Remote { address, port })
}

fn read_end(info: &[u8], address_at: usize, port_at: usize) -> Option<(IpAddr, u16)> {
    // The port is stored in network order at the start of a 32-bit field.
    let port = u16::from_be_bytes(read(info, port_at)?);
    let address: [u8; 16] = read(info, address_at)?;
    let address = if info.get(layout::IP_VERSION)? & layout::IPV6 != 0 {
        IpAddr::V6(Ipv6Addr::from(address)).to_canonical()
    } else {
        IpAddr::V4(Ipv4Addr::from(read::<4>(&address, 12)?))
    };
    Some((address, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn finds_this_very_program_and_the_ports_it_opens() {
        let me = i32::try_from(std::process::id()).unwrap();
        let mine = running().into_iter().find(|process| process.pid == me).unwrap();
        assert_eq!(mine.path.canonicalize().unwrap(), std::env::current_exe().unwrap().canonicalize().unwrap());

        for address in ["127.0.0.1:0", "[::1]:0"] {
            let socket = TcpListener::bind(address).unwrap();
            let opened = socket.local_addr().unwrap();
            assert!(listeners(me).contains(&Listener { address: opened.ip(), port: opened.port() }), "{opened}");
        }
    }

    #[test]
    fn sees_who_this_very_program_talks_to() {
        let me = i32::try_from(std::process::id()).unwrap();
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let server = TcpListener::bind(address).unwrap();
            let there = server.local_addr().unwrap();
            let client = std::net::TcpStream::connect(there).unwrap();
            let remote = Remote { address: there.ip(), port: there.port() };
            assert!(connections(me).contains(&remote), "{remote:?}");
            drop(client);
        }
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(!connections(me).iter().any(|remote| remote.port == 9));
        udp.connect("127.0.0.1:9").unwrap();
        assert!(connections(me).iter().any(|remote| remote.port == 9));
    }

    #[test]
    fn sees_the_files_this_very_program_writes() {
        let me = i32::try_from(std::process::id()).unwrap();
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!("ronde-open-{me}"));
        let writing = std::fs::File::create(&path).unwrap();
        assert!(files_being_written(me).contains(&path));
        drop(writing);
        let _reading = std::fs::File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(!files_being_written(me).contains(&path));
        release_memory();
        assert!(free_space(&std::env::temp_dir()).unwrap() > 0);
    }

    #[test]
    fn reads_the_files_a_program_was_asked_to_work_on() {
        let folder = std::env::temp_dir().canonicalize().unwrap();
        let mut command = std::process::Command::new("/bin/sh");
        let mut child =
            command.args(["-c", "sleep 30; :", "name", "report.txt", "/a/b.txt"]).current_dir(&folder).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let named = files_named(i32::try_from(child.id()).unwrap());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(named.contains(&folder.join("report.txt")) && named.contains(&PathBuf::from("/a/b.txt")), "{named:?}");
        assert_eq!(read_arguments(b"\x02\0\0\0/bin/x\0\0\0x\0one\0PATH=no\0"), Some(vec![b"one".to_vec()]));
        for damaged in [&b""[..], b"\x02\0\0\0", b"\xff\xff\xff\xff/x\0a\0", b"\x02\0\0\0/bin/x"] {
            assert_eq!(read_arguments(damaged), None);
        }
    }

    #[test]
    fn pauses_and_resumes_only_the_same_run() {
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("/bin/sleep").arg("30").process_group(0).spawn().unwrap();
        let run = Run::of(i32::try_from(child.id()).unwrap()).unwrap();
        assert_eq!(run.whole_group(), [run]);
        run.pause_group().unwrap();
        assert!(run.is_paused());
        run.resume().unwrap();
        assert!(!run.is_paused() && run.is_alive());
        let other = Run { started: (1, 1), ..run };
        assert!(!other.is_alive() && other.resume().is_err());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(run.pause_group().is_err() && run.resume().is_err());
        for group in [-1, 0, 1] {
            assert!(Run { group, ..run }.pause_group().is_err());
        }
    }

    #[test]
    fn a_process_that_does_not_exist_gives_nothing() {
        assert!(path_of(i32::MAX).is_none());
        assert!(listeners(i32::MAX).is_empty());
    }
}
