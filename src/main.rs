//! `zetlyn-relay [PORT] [FOLDER]`: 7600 and `./relay` by default. Listens on 127.0.0.1 unless
//! ZETLYN_RELAY_LISTEN says otherwise; behind a proxy that sets X-Forwarded-For (Caddy), set
//! ZETLYN_RELAY_TRUST_PROXY=1 so limits count the real caller.

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "-h" || a == "--help") {
        println!("zetlyn-relay [PORT] [FOLDER]   7600 and ./relay by default\n  ZETLYN_RELAY_LISTEN       address to listen on (127.0.0.1)\n  ZETLYN_RELAY_TRUST_PROXY  1: the caller is the first X-Forwarded-For address");
        return std::process::ExitCode::SUCCESS;
    }
    match zetlyn_relay::server::run(args.first().map(String::as_str), args.get(1).map(String::as_str)).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("zetlyn-relay: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
