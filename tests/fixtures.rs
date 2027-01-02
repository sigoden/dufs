use assert_fs::fixture::TempDir;
use assert_fs::prelude::*;
use reqwest::Url;
use rstest::fixture;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread::sleep;
use std::time::{Duration, Instant};

#[allow(dead_code)]
pub type Error = Box<dyn std::error::Error>;

// Ports are picked from below the OS ephemeral port ranges (which start at
// 32768 on Linux and 49152 on macOS/Windows), so the kernel does not hand them
// out as source ports for the parallel tests' outgoing connections between
// picking a port and dufs binding it.
const PORT_RANGE_START: u16 = 10000;
const PORT_RANGE_END: u16 = 30000;
const PORT_RANGE_LEN: u16 = PORT_RANGE_END - PORT_RANGE_START + 1;

static NEXT_PORT: OnceLock<AtomicU16> = OnceLock::new();

// A port still has to be released before dufs can bind it, so two tests can
// pick the same port in that window (see #726). Ports are therefore registered
// here from the moment they are picked until the server using them has exited,
// and picking a port skips the ones already registered. The list only covers a
// single test binary (fixtures.rs is compiled into each one), which is enough
// because `cargo test` runs test binaries one at a time.
#[allow(dead_code)]
static RESERVED_PORTS: Mutex<Vec<u16>> = Mutex::new(Vec::new());

// On macOS there is no `SOCK_CLOEXEC`: socket2 creates sockets with `socket()`
// and sets `FD_CLOEXEC` in a separate call. If another test spawns a child in
// that window, the child inherits the descriptor without close-on-exec. The
// parent then binds and closes the probe socket, but the child still holds the
// bound socket, so the test's dufs can no longer bind that port. Serialize
// creating probe sockets and spawning child processes to close that race; the
// same lock also prevents Rust's non-atomic pipe setup from leaking across
// concurrent spawns.
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

#[allow(dead_code)]
fn spawn_guard() -> std::sync::MutexGuard<'static, ()> {
    SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Run `f` while no other thread is creating a probe socket or spawning a child.
#[allow(dead_code)]
pub fn with_spawn_lock<R>(f: impl FnOnce() -> R) -> R {
    let _guard = spawn_guard();
    f()
}

#[allow(dead_code)]
pub trait CommandSpawn {
    fn spawn_locked(&mut self) -> std::io::Result<Child>;
}

impl CommandSpawn for Command {
    fn spawn_locked(&mut self) -> std::io::Result<Child> {
        let _guard = spawn_guard();
        self.spawn()
    }
}

#[allow(dead_code)]
pub const BIN_FILE: &str = "binary.bin";

/// Deliberately includes non-ASCII characters, spaces, a literal XML entity
/// (`&amp;`), and URL-reserved characters (`&`, `#`, `%`, `=`) so encoding and
/// escaping are exercised across paths, queries, listings, and archives.
#[allow(dead_code)]
pub const SPECIAL_CHARS_FILE: &str = "😀 中文 &amp; &'~-%#= [a]@c.bin";

/// File names for testing purpose
#[allow(dead_code)]
pub static FILES: &[&str] = &[
    ".env",
    "100%.txt",
    "test.txt",
    "test.html",
    "index.html",
    #[cfg(not(target_os = "windows"))]
    "file\n1.txt",
    BIN_FILE,
    SPECIAL_CHARS_FILE,
];

/// Directory names for testing directory don't exist
#[allow(dead_code)]
pub static DIR_NO_FOUND: &str = "dir-no-found/";

/// Directory names for testing directory don't have index.html
#[allow(dead_code)]
pub static DIR_NO_INDEX: &str = "dir-no-index/";

/// Directory names for testing hidden
const DIR_GIT: &str = ".git/";

/// Directory names for testings assets override
#[allow(dead_code)]
pub static DIR_ASSETS: &str = "dir-assets/";

/// Directory names for testing purpose
const DIRECTORIES: &[&str] = &["dir1/", "dir2/", "dir3/", DIR_NO_INDEX, DIR_GIT, DIR_ASSETS];

/// Every entry the default fixture exposes at the repository root.
#[allow(dead_code)]
pub fn root_entries() -> Vec<&'static str> {
    FILES
        .iter()
        .copied()
        .chain(DIRECTORIES.iter().copied())
        .chain(["content-types/", "dir4/"])
        .collect()
}

/// Test fixture which creates a temporary directory with a few files and directories inside.
/// The directories also contain files.
#[fixture]
#[allow(dead_code)]
pub fn tmpdir() -> TempDir {
    let tmpdir = assert_fs::TempDir::new().expect("Couldn't create a temp dir for tests");
    for file in FILES {
        if *file == BIN_FILE {
            tmpdir.child(file).write_binary(b"bin\0\x00123").unwrap();
        } else if *file == SPECIAL_CHARS_FILE {
            tmpdir.child(file).write_str(file).unwrap();
        } else {
            tmpdir
                .child(file)
                .write_str(&format!("This is {file}"))
                .unwrap();
        }
    }
    for directory in DIRECTORIES {
        if *directory == DIR_ASSETS {
            tmpdir
                .child(format!("{}{}", directory, "index.html"))
                .write_str("__ASSETS_PREFIX__index.js;<template id=\"index-data\">__INDEX_DATA__</template>")
                .unwrap();
        } else {
            for file in FILES {
                if *directory == DIR_NO_INDEX && *file == "index.html" {
                    continue;
                }
                if *file == BIN_FILE {
                    tmpdir
                        .child(format!("{directory}{file}"))
                        .write_binary(b"bin\0\x00123")
                        .unwrap();
                } else if *file == SPECIAL_CHARS_FILE {
                    tmpdir
                        .child(format!("{directory}{file}"))
                        .write_str(file)
                        .unwrap();
                } else {
                    tmpdir
                        .child(format!("{directory}{file}"))
                        .write_str(&format!("This is {directory}{file}"))
                        .unwrap();
                }
            }
        }
    }
    tmpdir.child("dir4/hidden").touch().unwrap();
    tmpdir
        .child("content-types/bin.tar")
        .write_binary(b"\x7f\x45\x4c\x46\x02\x01\x00\x00")
        .unwrap();
    tmpdir
        .child("content-types/bin")
        .write_binary(b"\x7f\x45\x4c\x46\x02\x01\x00\x00")
        .unwrap();
    tmpdir
        .child("content-types/file-utf8.txt")
        .write_str("世界")
        .unwrap();
    tmpdir
        .child("content-types/file-gbk.txt")
        .write_binary(b"\xca\xc0\xbd\xe7")
        .unwrap();
    tmpdir
        .child("content-types/file")
        .write_str("世界")
        .unwrap();

    tmpdir
}

/// A port picked for a single test and kept out of circulation until dropped.
#[allow(dead_code)]
pub struct Port {
    num: u16,
}

impl Port {
    fn reserve() -> Port {
        let _spawn_guard = spawn_guard();
        let mut reserved = RESERVED_PORTS.lock().unwrap_or_else(|e| e.into_inner());
        let ipv6_available = is_ipv6_available();
        for _ in 0..PORT_RANGE_LEN {
            let num = next_port();
            if reserved.contains(&num) || !is_port_free(num, ipv6_available) {
                continue;
            }
            reserved.push(num);
            return Port { num };
        }
        panic!("Couldn't find a free local port");
    }
}

fn next_port() -> u16 {
    let next = NEXT_PORT.get_or_init(|| AtomicU16::new(std::process::id() as u16));
    let offset = next.fetch_add(1, Ordering::Relaxed);
    PORT_RANGE_START + (offset % PORT_RANGE_LEN)
}

/// Check that dufs can bind the port on every wildcard address it listens on.
fn is_port_free(num: u16, ipv6_available: bool) -> bool {
    let ipv4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, num));
    if !is_addr_bindable(ipv4, false) {
        return false;
    }
    if ipv6_available {
        let ipv6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, num, 0, 0));
        if !is_addr_bindable(ipv6, true) {
            return false;
        }
    }
    true
}

fn is_addr_bindable(addr: SocketAddr, only_v6: bool) -> bool {
    let Ok(socket) = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
    else {
        return false;
    };
    if only_v6 && socket.set_only_v6(true).is_err() {
        return false;
    }
    socket.bind(&addr.into()).is_ok()
}

impl Drop for Port {
    fn drop(&mut self) {
        let mut reserved = RESERVED_PORTS.lock().unwrap_or_else(|e| e.into_inner());
        reserved.retain(|num| *num != self.num);
    }
}

impl std::fmt::Display for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.num.fmt(f)
    }
}

/// Pick a free port that no other test is using.
#[fixture]
#[allow(dead_code)]
pub fn port() -> Port {
    Port::reserve()
}

/// Run dufs as a server; Start with a temporary directory, a free port and some
/// optional arguments then wait for a while for the server setup to complete.
#[fixture]
#[allow(dead_code)]
pub fn server<I>(#[default(&[] as &[&str])] args: I) -> TestServer
where
    I: IntoIterator + Clone,
    I::Item: AsRef<std::ffi::OsStr>,
{
    let tmpdir = tmpdir();
    let port = port();
    let child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .args(args.clone())
        .stdout(Stdio::null())
        .spawn_locked()
        .expect("Couldn't run test binary");
    let is_tls = args
        .into_iter()
        .any(|x| x.as_ref().to_str().unwrap().contains("tls"));

    wait_for_port(&port);
    TestServer::new(port, tmpdir, child, is_tls)
}

/// Whether the host can actually use IPv6.
#[allow(dead_code)]
pub fn is_ipv6_available() -> bool {
    std::net::TcpListener::bind("[::]:0").is_ok() && std::net::TcpListener::bind("[::1]:0").is_ok()
}

/// Wait up to about 3s for the server on `port` to become reachable.
pub fn wait_for_port(port: &Port) {
    let start_wait = Instant::now();

    while TcpStream::connect(("localhost", port.num)).is_err() {
        sleep(Duration::from_millis(250));

        if start_wait.elapsed().as_secs() > 2 {
            panic!("timeout waiting for port {port}");
        }
    }
}

#[allow(dead_code)]
pub struct TestServer {
    port: Port,
    tmpdir: TempDir,
    child: Child,
    is_tls: bool,
}

#[allow(dead_code)]
impl TestServer {
    pub fn new(port: Port, tmpdir: TempDir, child: Child, is_tls: bool) -> Self {
        Self {
            port,
            tmpdir,
            child,
            is_tls,
        }
    }

    pub fn url(&self) -> Url {
        let protocol = if self.is_tls { "https" } else { "http" };
        Url::parse(&format!("{}://localhost:{}", protocol, self.port)).unwrap()
    }

    pub fn path(&self) -> &std::path::Path {
        self.tmpdir.path()
    }

    pub fn port(&self) -> u16 {
        self.port.num
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.child.kill().expect("Couldn't kill test server");
        self.child.wait().unwrap();
    }
}
