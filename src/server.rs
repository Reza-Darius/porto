use std::io::ErrorKind;
use std::net::SocketAddr;

use anyhow::Result;
use hyper::Request;
use hyper_util::rt::TokioExecutor;
use hyper_util::server::conn::auto::Builder;
use hyper_util::server::graceful::Watcher;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::select;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{debug, error, info, instrument, warn};

use crate::config::*;
use crate::ctrl::*;
use crate::services::*;
use crate::setup::*;
use crate::utils::*;

/// in seconds
const SHUTDOWN_TIMEOUT: u8 = 10;

#[instrument(skip_all)]
pub async fn run(config: &PortoConfig) -> Result<()> {
    let mut ctrl_rx = setup_ctrl_sock(&config.internal.ctrl_sock_path)?;
    let listener = setup_listener(config)?;
    let tls_acceptor = setup_tls_from_file(&config.tls)?;
    let service = setup_service4(config);

    let graceful = hyper_util::server::graceful::GracefulShutdown::new();

    info!("listening on {}", config.addr());

    send_notify(CtrlMsg::Ready).await?;

    loop {
        let tls_acceptor = tls_acceptor.clone();
        let watcher = graceful.watcher();
        let service = service.clone();

        select! {
            Ok((tcp_stream, remote_addr)) = listener.accept() => {
                tokio::spawn(async move {
                    if is_tls(&tcp_stream).await {
                        handle_https(tcp_stream, remote_addr, tls_acceptor, service, watcher).await;
                    } else {
                        handle_http(tcp_stream, remote_addr, service, watcher).await;
                    }
                });
            }

            Some(ctrl_msg) = ctrl_rx.recv() => {
                match ctrl_msg {
                    CtrlMsg::Stop => {
                        break
                    },
                    // TODO: make something nice here
                    // the service should probably hold a stat struct or something and send it out
                    CtrlMsg::Status => {},
                    CtrlMsg::Ready => {
                        warn!("Ready message received");
                    }
                }
            }

            sig_res = tokio::signal::ctrl_c() => {
                if sig_res.is_err() {
                    panic!("unexpected signal error")
                }
                break;
            }
        }
    }

    info!("shutting down server...");
    drop(listener);

    select! {
        _ = graceful.shutdown() => {
            debug!("all connections closed");
        },
        _ = tokio::time::sleep(std::time::Duration::from_secs(SHUTDOWN_TIMEOUT as u64)) => {
            debug!("timed out wait for all connections to close");
        }
    }
    send_notify(CtrlMsg::Stop).await?;
    info!("goodbye!");
    Ok(())
}

async fn handle_https(
    stream: TcpStream,
    addr: SocketAddr,
    tls: TlsAcceptor,
    service: HyperService,
    watcher: Watcher,
) {
    // TLS handshake
    let t = Instant::now();
    let tls_stream = match tls.accept(stream).await {
        Ok(tls_stream) => TokioIo::new(tls_stream),
        Err(e) => {
            error!(?e, "failed to perform tls handshake");
            return;
        }
    };
    debug!(duration_ms = t.elapsed().as_millis(), "TLS handshake time");

    // attaching infos for rate limiting
    let service = service.map_request(move |mut req: Request<_>| {
        req.extensions_mut().insert(addr);
        req
    });

    let builder = Builder::new(TokioExecutor::new());
    let conn = builder.serve_connection(tls_stream, TowerToHyperService::new(service));
    let conn = watcher.watch(conn);
    if let Err(e) = conn.await {
        // ignoring rustls EOF errors
        if let Some(e) = e.downcast_ref::<std::io::Error>() {
            if e.kind() != ErrorKind::UnexpectedEof {
                error!("got MyError: {:?}", e);
            }
        } else {
            error!("error when serving connection {e:#}");
        }
    };

    debug!("stream closed");
}

async fn handle_http(stream: TcpStream, addr: SocketAddr, service: HyperService, watcher: Watcher) {
    // attaching infos for rate limiting
    let service = service.map_request(move |mut req: Request<_>| {
        req.extensions_mut().insert(addr);
        req
    });

    let builder = Builder::new(TokioExecutor::new());
    let conn = builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(service));
    let conn = watcher.watch(conn);

    if let Err(e) = conn.await {
        error!("error when serving connection {e:#}");
    };

    debug!("stream closed");
}

/// checks stream for client hello
#[inline(always)]
async fn is_tls(stream: &TcpStream) -> bool {
    let mut peek_buf = [0u8; 1];
    match stream.peek(&mut peek_buf).await {
        // a https "client hello" starts with 0x16
        Ok(1) => peek_buf[0] == 0x16,
        _ => false,
    }
}
