//! wasmux s'embarque et exécute la colle shell.
#[test]
fn busybox_pipeline_runs() {
    let sb =
        wasmux::Sandbox::builder().mount("/", wasmux::MemVfs::new().with_file("/data.txt", b"b\na\nb\n".to_vec())).build().expect("build");
    let out = sb.shell("sort /data.txt | uniq -c | sort -rn | head -1").output().expect("run");
    assert_eq!(out.stdout_string().split_whitespace().collect::<Vec<_>>(), vec!["2", "b"]);
}
