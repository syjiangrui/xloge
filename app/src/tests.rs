use super::*;
use cpui_test::{Harness, Role, Setup};
use std::{fs, io::Write, time::Instant};
use zip::{write::SimpleFileOptions, ZipWriter};

fn record() -> Vec<u8> {
    let mut bytes = vec![0x08, 1, 0, 12, 12, 5, 0, 0, 0];
    bytes.resize(73, 0);
    bytes.extend_from_slice(b"hello\0");
    bytes
}

fn archive(path: &Path, name: &str) {
    let mut zip = ZipWriter::new(fs::File::create(path).unwrap());
    zip.start_file(
        name,
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
    )
    .unwrap();
    zip.write_all(&record()).unwrap();
    zip.finish().unwrap();
}

fn finish(h: &mut Harness<Xloge>) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while h.app.task.is_some() {
        assert!(Instant::now() < deadline);
        h.frame();
        thread::yield_now();
    }
    h.frame();
}

#[test]
fn drop_zip_drag_result_and_save() {
    let temp = tempfile::tempdir().unwrap();
    let zip = temp.path().join("wechat-logs.zip");
    archive(&zip, "日志/app.xlog");
    let mut h = Harness::with(
        Setup::new()
            .size(480, 346)
            .scale(2.0)
            .fonts(cpui::FontSet::default()),
        Xloge::default(),
    );
    h.ctx
        .set_title_bar_insets(cpui::TitleBarInsets::new(78.0, 0.0, 32.0));
    h.frame();
    h.get(Role::Button, "选择 ZIP 或文件夹…");
    h.ctx.input.file_hover = true;
    h.frame();
    h.get(Role::Label, "松开，开始处理");
    h.ctx.input.file_hover = false;
    h.ctx.input.dropped.push(zip.clone());
    h.frame();
    finish(&mut h);
    let output = h.app.result.as_ref().expect("ZIP decoded").path.clone();
    assert_eq!(fs::read(output.join("日志/app.log")).unwrap(), b"hello");
    assert!(!output.join("日志/app.xlog").exists());
    let center = h.get(Role::Label, "wechat-logs_decoded").center();
    h.press_at(center);
    let drag = h
        .move_to((center.0 + 20.0, center.1))
        .drag_out
        .expect("file drag");
    assert_eq!(drag.as_files(), std::slice::from_ref(&output));
    h.ctx.input.drag_ended = Some(DragEnd::Cancelled);
    h.release();
    h.frame();
    let dialog = h.click(Role::Button, "另存到…").file_dialog.unwrap();
    let dest = temp.path().join("saved");
    h.ctx.input.file_dialog = Some((dialog.0, vec![dest.clone()]));
    h.frame();
    finish(&mut h);
    assert!(h.app.saved, "{:?}", h.app.error);
    h.click(Role::Button, "处理下一份");
    assert!(h.app.result.is_none());
    assert!(!output.exists());
    assert_eq!(fs::read(dest.join("日志/app.log")).unwrap(), b"hello");
    assert!(zip.is_file());
}

#[test]
fn folder_preserves_originals_collisions_and_failed_records() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for name in ["ok.XLOG", "conflict.xlog", "partial.xlog"] {
        fs::write(root.join(name), record()).unwrap();
    }
    fs::write(
        root.join("partial.xlog"),
        [record(), vec![1, 2, 3]].concat(),
    )
    .unwrap();
    fs::write(root.join("bad.xlog"), b"invalid").unwrap();
    fs::write(root.join("conflict.log"), b"existing").unwrap();
    let flag = AtomicBool::new(false);
    let result = job::prepare(root, &flag, |_| {}).unwrap();
    assert_eq!(result.decoded, 1);
    assert_eq!(result.issues.len(), 3);
    assert_eq!(fs::read(root.join("ok.XLOG")).unwrap(), record());
    assert!(!root.join("ok.log").exists());
    assert_eq!(fs::read(result.path.join("ok.log")).unwrap(), b"hello");
    assert_eq!(
        fs::read(result.path.join("conflict.log")).unwrap(),
        b"existing"
    );
    assert_eq!(fs::read(result.path.join("bad.xlog")).unwrap(), b"invalid");
    assert!(result.path.join("partial.xlog").is_file());
    assert_eq!(fs::read(result.path.join("partial.log")).unwrap(), b"hello");
    let existing = root.join("existing");
    fs::create_dir(&existing).unwrap();
    assert!(result.save(&existing, &flag).is_err());
    assert_eq!(fs::read_dir(existing).unwrap().count(), 0);
}

#[test]
fn rejects_unsafe_zip_paths_and_cancellation() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("unsafe.zip");
    archive(&path, "../outside.xlog");
    let flag = AtomicBool::new(false);
    assert!(matches!(
        job::prepare(&path, &flag, |_| {}),
        Err(Error::UnsafeArchive)
    ));
    assert!(matches!(
        job::prepare(temp.path(), &flag, |_| {}),
        Err(Error::NoLogs)
    ));
    fs::write(temp.path().join("test.xlog"), record()).unwrap();
    let cancelled = job::prepare(temp.path(), &flag, |_| flag.store(true, Ordering::Relaxed));
    assert!(matches!(cancelled, Err(Error::Cancelled)));
    assert_eq!(fs::read(temp.path().join("test.xlog")).unwrap(), record());
}
