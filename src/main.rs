mod auth;
mod cli;
mod error;
mod fs;
mod html;
mod http;
mod http_logger;
mod logger;
mod server;
mod utils;

#[macro_use]
extern crate log;

use crate::cli::{build_cli, print_completions, print_settings_help, Args};
use crate::http::{LingerCloseIo, StartupTimeoutIo};
use crate::server::Server;
#[cfg(feature = "tls")]
use crate::utils::{load_certs, load_private_key};

use crate::cli::BindAddr;
use anyhow::{anyhow, bail, Context, Result};
use clap_complete::Shell;
use futures_util::future::join_all;

use hyper::{body::Incoming, service::service_fn, Request};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
};
use std::future::Future;
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
#[cfg(feature = "tls")]
use tokio::time::timeout;
use tokio::{net::TcpListener, task::JoinHandle};
#[cfg(feature = "tls")]
use tokio_rustls::{
    rustls::{crypto::ring, ServerConfig},
    TlsAcceptor,
};

#[tokio::main]
async fn main() -> Result<()> {
    let cmd = build_cli();
    let matches = cmd.get_matches();
    if let Some(generator) = matches.get_one::<Shell>("completions") {
        let mut cmd = build_cli();
        print_completions(*generator, &mut cmd);
        return Ok(());
    }
    if matches
        .get_many::<String>("set")
        .is_some_and(|values| values.into_iter().any(|value| value == "help"))
    {
        print_settings_help();
        return Ok(());
    }
    let args = Args::parse(matches)?;
    logger::init(args.log_file.clone()).map_err(|e| anyhow!("Failed to init logger, {e}"))?;
    let print_addrs = check_addrs(&args)?;
    let running = Arc::new(AtomicBool::new(true));
    let listening = print_listening(&args, &print_addrs)?;
    let handles = serve(args, running.clone())?;
    println!("{listening}");

    tokio::select! {
        ret = join_all(handles) => {
            for r in ret {
                if let Err(e) = r {
                    error!("{e}");
                }
            }
            Ok(())
        },
        _ = shutdown_signal() => {
            running.store(false, Ordering::SeqCst);
            Ok(())
        },
    }
}

fn serve(args: Args, running: Arc<AtomicBool>) -> Result<Vec<JoinHandle<()>>> {
    let addrs = args.addrs.clone();
    let port = args.port;
    let tls_config = (args.tls_cert.clone(), args.tls_key.clone());
    let max_connections = args.set.max_connections;
    let header_read_timeout = args.set.header_read_timeout;
    #[cfg(feature = "tls")]
    let tls_handshake_timeout = args.set.tls_handshake_timeout;
    let connection_limit = (max_connections > 0).then(|| Arc::new(Semaphore::new(max_connections)));
    let server_handle = Arc::new(Server::init(args, running)?);
    let mut handles = vec![];
    for bind_addr in addrs.iter() {
        let server_handle = server_handle.clone();
        let connection_limit = connection_limit.clone();
        match bind_addr {
            BindAddr::IpAddr(ip) => {
                let listener = create_listener(SocketAddr::new(*ip, port))
                    .with_context(|| format!("Failed to bind `{ip}:{port}`"))?;

                match &tls_config {
                    #[cfg(feature = "tls")]
                    (Some(cert_file), Some(key_file)) => {
                        let certs = load_certs(cert_file)?;
                        let key = load_private_key(key_file)?;
                        // Select the `ring` provider explicitly instead of relying on
                        // rustls' feature-based auto-detection, which panics when more
                        // than one provider is enabled (e.g. via dev-dependencies).
                        // `ring::default_provider` is deprecated in favor of providers
                        // with post-quantum key exchange, but dufs keeps `ring` here to
                        // avoid pulling in `aws-lc-rs` for release builds.
                        #[allow(deprecated)]
                        let mut config =
                            ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                                .with_safe_default_protocol_versions()?
                                .with_no_client_auth()
                                .with_single_cert(certs, key)?;
                        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                        let config = Arc::new(config);
                        let tls_accepter = TlsAcceptor::from(config);

                        let handle = spawn_tls_listener(
                            listener,
                            tls_accepter,
                            tls_handshake_timeout,
                            server_handle,
                            connection_limit,
                            header_read_timeout,
                        );
                        handles.push(handle);
                    }
                    (None, None) => {
                        let handle = spawn_plain_listener(
                            listener,
                            server_handle,
                            connection_limit,
                            header_read_timeout,
                        );
                        handles.push(handle);
                    }
                    _ => {
                        bail!("tls-cert and tls-key must be set together")
                    }
                };
            }
            #[cfg(unix)]
            BindAddr::SocketPath(path) => {
                let socket_path = if path.starts_with('@')
                    && cfg!(any(target_os = "linux", target_os = "android"))
                {
                    use std::os::unix::ffi::OsStringExt;
                    let mut path_buf = path.as_bytes().to_vec();
                    path_buf[0] = b'\0';
                    std::ffi::OsString::from_vec(path_buf)
                } else {
                    let _ = std::fs::remove_file(path);
                    path.into()
                };
                let listener = tokio::net::UnixListener::bind(socket_path)
                    .with_context(|| format!("Failed to bind `{path}`"))?;
                let handle = spawn_plain_listener(
                    listener,
                    server_handle,
                    connection_limit,
                    header_read_timeout,
                );
                handles.push(handle);
            }
        }
    }
    Ok(handles)
}

trait ConnectionListener: Send + Sync {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    type Addr: Send + 'static;

    // `async fn` in traits does not guarantee the returned future is `Send`.
    fn accept(&self) -> impl Future<Output = std::io::Result<(Self::Stream, Self::Addr)>> + Send;
}

// Clippy's `manual_async_fn` suggestion cannot express the explicit `Send`
// bound required by the trait signature above.
#[allow(clippy::manual_async_fn)]
impl ConnectionListener for TcpListener {
    type Stream = tokio::net::TcpStream;
    type Addr = Option<SocketAddr>;

    fn accept(&self) -> impl Future<Output = std::io::Result<(Self::Stream, Self::Addr)>> + Send {
        async move {
            TcpListener::accept(self)
                .await
                .map(|(stream, addr)| (stream, Some(addr)))
        }
    }
}

// Clippy's `manual_async_fn` suggestion cannot express the explicit `Send`
// bound required by the trait signature above.
#[cfg(unix)]
#[allow(clippy::manual_async_fn)]
impl ConnectionListener for tokio::net::UnixListener {
    type Stream = tokio::net::UnixStream;
    type Addr = Option<SocketAddr>;

    fn accept(&self) -> impl Future<Output = std::io::Result<(Self::Stream, Self::Addr)>> + Send {
        async move {
            tokio::net::UnixListener::accept(self)
                .await
                .map(|(stream, _)| (stream, None))
        }
    }
}

fn spawn_listener<L, F, Fut>(
    listener: L,
    server_handle: Arc<Server>,
    connection_limit: Option<Arc<Semaphore>>,
    header_read_timeout: Duration,
    handle_connection: F,
) -> JoinHandle<()>
where
    L: ConnectionListener + Send + 'static,
    F: FnOnce(L::Stream, L::Addr, Arc<Server>, Duration) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            let Ok((stream, addr)) = listener.accept().await else {
                continue;
            };
            let Ok(permit) = acquire_connection_permit(connection_limit.as_ref()).await else {
                continue;
            };
            let handle_connection = handle_connection.clone();
            let server_handle = server_handle.clone();
            tokio::spawn(async move {
                let _permit = permit;
                handle_connection(stream, addr, server_handle, header_read_timeout).await;
            });
        }
    })
}

fn spawn_plain_listener<L>(
    listener: L,
    server_handle: Arc<Server>,
    connection_limit: Option<Arc<Semaphore>>,
    header_read_timeout: Duration,
) -> JoinHandle<()>
where
    L: ConnectionListener<Addr = Option<SocketAddr>> + Send + 'static,
{
    spawn_listener(
        listener,
        server_handle,
        connection_limit,
        header_read_timeout,
        |stream, addr, server_handle, header_read_timeout| async move {
            handle_stream(server_handle, stream, addr, header_read_timeout).await;
        },
    )
}

#[cfg(feature = "tls")]
fn spawn_tls_listener(
    listener: TcpListener,
    tls_accepter: TlsAcceptor,
    tls_handshake_timeout: Duration,
    server_handle: Arc<Server>,
    connection_limit: Option<Arc<Semaphore>>,
    header_read_timeout: Duration,
) -> JoinHandle<()> {
    spawn_listener(
        listener,
        server_handle,
        connection_limit,
        header_read_timeout,
        move |stream, addr, server_handle, header_read_timeout| async move {
            let stream = if tls_handshake_timeout.is_zero() {
                tls_accepter.accept(stream).await.ok()
            } else {
                timeout(tls_handshake_timeout, tls_accepter.accept(stream))
                    .await
                    .ok()
                    .and_then(|v| v.ok())
            };
            let Some(stream) = stream else {
                return;
            };
            handle_stream(server_handle, stream, addr, header_read_timeout).await;
        },
    )
}

async fn acquire_connection_permit(
    limit: Option<&Arc<Semaphore>>,
) -> std::result::Result<Option<OwnedSemaphorePermit>, tokio::sync::AcquireError> {
    match limit {
        Some(semaphore) => semaphore.clone().acquire_owned().await.map(Some),
        None => Ok(None),
    }
}

async fn handle_stream<T>(
    handle: Arc<Server>,
    stream: T,
    addr: Option<SocketAddr>,
    header_read_timeout: Duration,
) where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let linger_needed = Arc::new(AtomicBool::new(false));
    let service_linger_needed = linger_needed.clone();
    let hyper_service = service_fn(move |request: Request<Incoming>| {
        let handle = handle.clone();
        let linger_needed = service_linger_needed.clone();
        async move {
            let outcome = handle.call(request, addr).await?;
            linger_needed.store(outcome.linger_needed, Ordering::Release);
            Ok::<_, hyper::Error>(outcome.response)
        }
    });

    let mut builder = Builder::new(TokioExecutor::new()).title_case_headers(true);
    if header_read_timeout.is_zero() {
        builder.http1().header_read_timeout(None);
    } else {
        let mut http1 = builder.http1();
        http1.timer(TokioTimer::new());
        http1.header_read_timeout(header_read_timeout);
    }
    let stream = TokioIo::new(LingerCloseIo::new(
        StartupTimeoutIo::new(stream, header_read_timeout),
        linger_needed,
    ));

    match builder
        .serve_connection_with_upgrades(stream, hyper_service)
        .await
    {
        Ok(()) => {}
        Err(_err) => {
            // This error only appears when the client doesn't send a request and terminate the connection.
            //
            // If client sends one request then terminate connection whenever, it doesn't appear.
        }
    }
}

fn create_listener(addr: SocketAddr) -> Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    // On Windows `SO_REUSEADDR` allows binding an address that is already in use,
    // so a second instance would start successfully but never receive connections.
    // Only set it elsewhere, where it just allows rebinding a port in `TIME_WAIT`.
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024 /* Default backlog */)?;
    let std_listener = StdTcpListener::from(socket);
    std_listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(std_listener)?;
    Ok(listener)
}

fn check_addrs(args: &Args) -> Result<Vec<BindAddr>> {
    let mut print_addrs = vec![];
    let has_unspecified = args
        .addrs
        .iter()
        .any(|a| matches!(a, BindAddr::IpAddr(ip) if ip.is_unspecified()));
    let (ipv4_addrs, ipv6_addrs) = if has_unspecified {
        interface_addrs()?
    } else {
        (vec![], vec![])
    };
    for bind_addr in args.addrs.iter() {
        match bind_addr {
            BindAddr::IpAddr(ip) => match &ip {
                IpAddr::V4(_) => {
                    if ip.is_unspecified() {
                        print_addrs.extend(ipv4_addrs.clone());
                    } else {
                        print_addrs.push(bind_addr.clone());
                    }
                }
                IpAddr::V6(_) => {
                    if ip.is_unspecified() {
                        print_addrs.extend(ipv6_addrs.clone());
                    } else {
                        print_addrs.push(bind_addr.clone());
                    }
                }
            },
            #[cfg(unix)]
            _ => print_addrs.push(bind_addr.clone()),
        }
    }
    print_addrs.sort_unstable();
    Ok(print_addrs)
}

fn interface_addrs() -> Result<(Vec<BindAddr>, Vec<BindAddr>)> {
    let (mut ipv4_addrs, mut ipv6_addrs) = (vec![], vec![]);
    let ifaces =
        if_addrs::get_if_addrs().with_context(|| "Failed to get local interface addresses")?;
    for iface in ifaces.into_iter() {
        let ip = iface.ip();
        if ip.is_ipv4() {
            ipv4_addrs.push(BindAddr::IpAddr(ip))
        }
        if ip.is_ipv6() {
            ipv6_addrs.push(BindAddr::IpAddr(ip))
        }
    }
    Ok((ipv4_addrs, ipv6_addrs))
}

fn print_listening(args: &Args, print_addrs: &[BindAddr]) -> Result<String> {
    let mut output = String::new();
    let urls = print_addrs
        .iter()
        .map(|bind_addr| match bind_addr {
            BindAddr::IpAddr(addr) => {
                let addr = match addr {
                    IpAddr::V4(_) => format!("{}:{}", addr, args.port),
                    IpAddr::V6(_) => format!("[{}]:{}", addr, args.port),
                };
                let protocol = if args.tls_cert.is_some() {
                    "https"
                } else {
                    "http"
                };
                format!("{}://{}{}", protocol, addr, args.uri_prefix)
            }
            #[cfg(unix)]
            BindAddr::SocketPath(path) => path.to_string(),
        })
        .collect::<Vec<_>>();

    if urls.len() == 1 {
        output.push_str(&format!("Listening on {}", urls[0]))
    } else {
        let info = urls
            .iter()
            .map(|v| format!("  {v}"))
            .collect::<Vec<String>>()
            .join("\n");
        output.push_str(&format!("Listening on:\n{info}\n"))
    }

    Ok(output)
}

async fn shutdown_signal() {
    if let Err(e) = tokio::signal::ctrl_c().await {
        error!("Failed to install CTRL+C signal handler, {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Args {
        let mut argv = vec![""];
        argv.extend_from_slice(args);
        Args::parse(build_cli().try_get_matches_from(argv).unwrap()).unwrap()
    }

    #[test]
    fn print_listening_formats_single_multi_tls_ipv6_and_unix() {
        let args = parse(&["--bind", "127.0.0.1", "--port", "5001"]);
        assert_eq!(
            print_listening(&args, &check_addrs(&args).unwrap()).unwrap(),
            "Listening on http://127.0.0.1:5001/"
        );

        let args = parse(&[
            "--bind",
            "127.0.0.1,::1",
            "--port",
            "5002",
            "--path-prefix",
            "pub",
        ]);
        assert_eq!(
            print_listening(&args, &check_addrs(&args).unwrap()).unwrap(),
            "Listening on:\n  http://127.0.0.1:5002/pub/\n  http://[::1]:5002/pub/\n"
        );

        let args = parse(&[
            "--bind",
            "127.0.0.1",
            "--port",
            "5003",
            "--tls-cert",
            "cert.pem",
            "--tls-key",
            "key.pem",
        ]);
        assert_eq!(
            print_listening(&args, &check_addrs(&args).unwrap()).unwrap(),
            "Listening on https://127.0.0.1:5003/"
        );

        #[cfg(unix)]
        {
            let args = parse(&["--bind", "/tmp/opencode/dufs.sock"]);
            assert_eq!(
                print_listening(&args, &check_addrs(&args).unwrap()).unwrap(),
                "Listening on /tmp/opencode/dufs.sock"
            );
        }
    }
}
