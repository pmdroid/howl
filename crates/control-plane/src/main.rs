use std::{
    env,
    net::{IpAddr, SocketAddr},
    process::ExitCode,
    sync::Arc,
};

use deadpool_postgres::{Manager, Pool};
use howl_control_plane::{
    ControlPlane, EnrollmentPin, Error, GitHub, Id, Result, migrate, pin_enrollment,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use tokio_postgres::{
    Config, NoTls,
    config::{Host, SslMode},
};
use tokio_postgres_rustls::MakeRustlsConnect;
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("howl-control-plane startup failed: {error:?}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let pool = database_pool()?;
    match args.as_slice() {
        [] => {}
        [flag] if flag == "--migrate" => return migrate(&pool).await,
        [flag, github_id, account, head, designation] if flag == "--pin-enrollment" => {
            let github_id = github_id
                .to_str()
                .and_then(|value| value.parse().ok())
                .ok_or(Error::Configuration)?;
            return pin_enrollment(
                &pool,
                EnrollmentPin {
                    github_id,
                    account_id: public_id(account.to_str())?,
                    authority_head: public_id(head.to_str())?,
                    designation_digest: public_id(designation.to_str())?,
                },
            )
            .await;
        }
        _ => return Err(Error::Configuration),
    }
    let bind: SocketAddr = env::var("HOWL_CONTROL_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()
        .map_err(|_| Error::Configuration)?;
    if !bind.ip().is_loopback() {
        return Err(Error::Configuration);
    }
    let github = GitHub::new(
        required("HOWL_GITHUB_CLIENT_ID")?,
        Zeroizing::new(required("HOWL_GITHUB_CLIENT_SECRET")?),
    )?;
    let audience = configured_id("HOWL_CONTROL_AUDIENCE")?;
    let state_key = configured_id("HOWL_CONTROL_STATE_KEY")?;
    let mut control = ControlPlane::new(pool, github, *audience, state_key)?;
    match env::var("HOWL_CONTROL_WEB_ORIGIN") {
        Ok(origin) if !origin.is_empty() => control = control.with_web_origin(&origin)?,
        Err(env::VarError::NotUnicode(_)) => return Err(Error::Configuration),
        _ => {}
    }
    let control = Arc::new(control);
    let housekeeping = Arc::clone(&control);
    tokio::spawn(async move { housekeeping.run_mailbox_maintenance().await });
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|_| Error::Configuration)?;
    axum::serve(listener, control.router())
        .await
        .map_err(|_| Error::Internal)
}

fn database_pool() -> Result<Pool> {
    let url = Zeroizing::new(required("HOWL_CONTROL_DATABASE_URL")?);
    let mut config: Config = url.parse().map_err(|_| Error::Configuration)?;
    if config.get_hosts().is_empty() {
        return Err(Error::Configuration);
    }
    let manager = if let Some(ca) = env::var_os("HOWL_CONTROL_DATABASE_CA") {
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_file_iter(ca).map_err(|_| Error::Configuration)? {
            roots
                .add(certificate.map_err(|_| Error::Configuration)?)
                .map_err(|_| Error::Configuration)?;
        }
        if roots.is_empty()
            || !config
                .get_hosts()
                .iter()
                .all(|host| matches!(host, Host::Tcp(_)))
        {
            return Err(Error::Configuration);
        }
        let tls =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|_| Error::Configuration)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.ssl_mode(SslMode::Require);
        Manager::new(config, MakeRustlsConnect::new(tls))
    } else {
        if config.get_hostaddrs().iter().any(|ip| !ip.is_loopback())
            || !config.get_hosts().iter().all(|host| match host {
                Host::Tcp(host) => host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()),
                #[cfg(unix)]
                Host::Unix(path) => path.is_absolute(),
            })
        {
            return Err(Error::Configuration);
        }
        Manager::new(config, NoTls)
    };
    Pool::builder(manager)
        .max_size(12)
        .build()
        .map_err(|_| Error::Configuration)
}

fn required(name: &str) -> Result<String> {
    env::var(name).map_err(|_| Error::Configuration)
}

fn configured_id(name: &str) -> Result<Zeroizing<Id>> {
    let text = Zeroizing::new(required(name)?);
    let mut id = Zeroizing::new([0; 32]);
    hex::decode_to_slice(&*text, &mut *id).map_err(|_| Error::Configuration)?;
    Ok(id)
}

fn public_id(value: Option<&str>) -> Result<Id> {
    let mut id = [0; 32];
    hex::decode_to_slice(value.ok_or(Error::Configuration)?, &mut id)
        .map_err(|_| Error::Configuration)?;
    Ok(id)
}
