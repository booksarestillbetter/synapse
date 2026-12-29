use std::process::Command;

#[test]
fn version_flag_prints_the_version() {
    for flag in ["--version", "-V"] {
        let out = Command::new(env!("CARGO_BIN_EXE_synapsed"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flag}: {out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            concat!("synapsed ", env!("CARGO_PKG_VERSION"))
        );
    }
}
