// SPDX-License-Identifier: Apache-2.0

//! Local admin executable for the controller, per design note 0014 D16 and erratum E7 (M6).

fn main() {
    let code = em_cli::run(
        std::env::args().skip(1),
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    );
    std::process::exit(code);
}
