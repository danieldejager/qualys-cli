fn main() {
    let check = std::env::args().any(|a| a == "--check");
    if let Err(e) = qualys::docsgen::generate(check) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
