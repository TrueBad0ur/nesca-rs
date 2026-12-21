use nesca_rs::app::{AppState, FtpPreview};
use nesca_rs::fingerprint::Category;
use nesca_rs::model::FoundRecord;
use nesca_rs::net;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn temp_app() -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let out = dir.path().join("results");
    std::fs::create_dir_all(&data).unwrap();
    let app = AppState::with_dirs(data, out).unwrap();
    (dir, app)
}

fn record(category: Category, target: &str, port: u16) -> FoundRecord {
    FoundRecord {
        timestamp: "00:00:00".into(),
        target: target.into(),
        ip: target.into(),
        port,
        category,
        title: "Hikvision DVR".into(),
        summary: "HTTP 200 OK".into(),
        detail: "Hikvision".into(),
        login: Some("admin".into()),
        password: Some("secret".into()),
        url: Some(format!("http://{target}:{port}/")),
        size: 128,
        encoding: "UTF-8".into(),
        mode: "IP".into(),
        country_code: "LOC".into(),
        country_name: "Local network".into(),
        city: None,
    }
}

#[test]
fn overlay_panels_are_exclusive_and_tabs_return_to_main_page() {
    let (_dir, mut app) = temp_app();
    app.open_edit_filter();
    assert!(app.edit_filter_open);
    app.toggle_job_window();
    assert!(app.job_window);
    assert!(!app.edit_filter_open);
    assert!(!app.dataflow_window);
    assert!(!app.map_window);
    assert!(!app.net_window);

    app.open_map();
    assert!(app.map_window);
    assert!(!app.job_window);

    app.toggle_net_window();
    assert!(app.net_window);
    assert!(!app.map_window);

    app.toggle_dataflow_window();
    assert!(app.dataflow_window);
    assert!(!app.net_window);

    // Clicking a main tab (even the one already selected) must close overlays.
    app.switch_tab(0);
    assert_eq!(app.session.tab, 0);
    assert!(!app.edit_filter_open);
    assert!(!app.job_window);
    assert!(!app.dataflow_window);
    assert!(!app.map_window);
    assert!(!app.net_window);

    app.open_map();
    app.switch_tab(0);
    assert!(!app.map_window);
    assert_eq!(app.session.tab, 0);

    app.open_edit_filter();
    app.open_edit_filter();
    assert!(!app.edit_filter_open, "active Edit filter button toggles it closed");
}

#[test]
fn camera_window_probes_and_stops_player() {
    let (_dir, mut app) = temp_app();
    let rec = record(Category::Camera, "2001:db8::1", 554);
    app.open_record(&rec);
    let view = app.camera_window.as_ref().expect("camera view");
    assert_eq!(view.record.port, 554);
    assert!(!view.candidates.is_empty());
    assert!(view.candidates.iter().any(|c| c.url.contains("[2001:db8::1]:554")));
    assert!(view.probing);
    // Probes fail quickly in the background; polling clears the probing flag.
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.camera_window.as_ref().is_some_and(|v| v.probing) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(30));
        app.poll_background();
    }
    assert!(!app.camera_window.as_ref().unwrap().probing);
    app.stop_player();
    assert!(app.player.is_none());
    app.close_record_window();
    assert!(app.camera_window.is_none());
}

#[test]
fn ssh_record_opens_action_panel_then_console() {
    let (_dir, mut app) = temp_app();
    let rec = record(Category::Ssh, "127.0.0.1", 1);
    app.open_record(&rec);
    assert!(app.ssh_window.is_none(), "clicking a finding must not auto-open SSH console");
    let panel = app.ssh_service_window.as_ref().expect("ssh finding panel");
    assert_eq!(panel.record.login.as_deref(), Some("admin"));
    app.open_ssh_console(rec);
    let view = app.ssh_window.as_ref().expect("ssh console");
    assert_eq!(view.command, "id");
    assert!(view.busy);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        app.poll_background();
        if !app.ssh_window.as_ref().unwrap().busy {
            break;
        }
        assert!(Instant::now() < deadline, "ssh command did not finish");
        thread::sleep(Duration::from_millis(30));
    }
    let out = &app.ssh_window.as_ref().unwrap().output;
    assert!(out.contains("$ id"), "output: {out}");
    assert!(out.to_ascii_lowercase().contains("ssh"), "output: {out}");
    app.close_record_window();
    assert!(app.ssh_window.is_none());
}

#[test]
fn ssh_banner_finding_opens_panel_and_brute_stays_manual() {
    let (_dir, mut app) = temp_app();
    let mut rec = record(Category::Ssh, "127.0.0.1", 22);
    rec.login = None;
    rec.password = None;
    rec.summary = "SSH service".into();
    rec.detail = "SSH-2.0-OpenSSH_9.6p1 Mock".into();
    rec.title = rec.detail.clone();
    app.open_record(&rec);
    assert!(app.ssh_window.is_none());
    assert!(app.ssh_service_window.is_some());
    app.wordlists = nesca_rs::wordlists::Wordlists::from_lists(
        Vec::new(), Vec::new(), Vec::new(), Vec::new(),
        Vec::new(), Vec::new(), Vec::new(), Vec::new(),
    );
    app.start_manual_ssh_brute();
    let view = app.ssh_service_window.as_ref().unwrap();
    assert!(!view.busy);
    assert!(view.status.contains("No SSH credentials"));
    // A non-empty list runs the manual brute worker in the background; a
    // closed local port finishes with no credentials and never opens a console.
    app.wordlists = nesca_rs::wordlists::Wordlists::from_lists(
        Vec::new(), Vec::new(), Vec::new(), Vec::new(),
        Vec::new(), Vec::new(), vec!["admin:secret".into()], Vec::new(),
    );
    app.start_manual_ssh_brute();
    let deadline = Instant::now() + Duration::from_secs(5);
    while app
        .ssh_service_window
        .as_ref()
        .is_some_and(|v| v.busy)
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(20));
        app.poll_background();
    }
    let view = app.ssh_service_window.as_ref().unwrap();
    assert!(!view.busy);
    assert!(view.status.contains("Brute finished"), "status: {}", view.status);
    assert!(app.ssh_window.is_none());
}

#[test]
fn telnet_console_auto_logs_in_and_sends_commands() {
    let (_dir, mut app) = temp_app();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_server = Arc::clone(&stop);
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .write_all(b"login: ")
            .unwrap();
        let mut buf = [0u8; 256];
        let n = stream.read(&mut buf).unwrap();
        let user = String::from_utf8_lossy(&buf[..n]).trim().to_string();
        assert_eq!(user, "admin");
        stream.write_all(b"Password: ").unwrap();
        let n = stream.read(&mut buf).unwrap();
        let pass = String::from_utf8_lossy(&buf[..n]).trim().to_string();
        assert_eq!(pass, "secret");
        stream.write_all(b"Welcome\r\n# ").unwrap();
        // Echo one interactive command.
        let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
        let n = stream.read(&mut buf).unwrap_or(0);
        if n > 0 {
            let cmd = String::from_utf8_lossy(&buf[..n]).trim().to_string();
            if !cmd.is_empty() {
                let _ = stream.write_all(format!("echo:{cmd}\r\n# ").as_bytes());
            }
        }
        let _ = stop_server.load(Ordering::Relaxed);
    });
    let rec = record(Category::Telnet, "127.0.0.1", port);
    app.open_record(&rec);
    assert!(app.telnet_window.is_some());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        app.poll_background();
        let logged = app
            .telnet_window
            .as_ref()
            .is_some_and(|v| v.sent_pass && v.output.contains("Welcome"));
        if logged {
            break;
        }
        assert!(Instant::now() < deadline, "telnet auto-login timeout");
        thread::sleep(Duration::from_millis(20));
    }
    app.send_telnet_line("whoami");
    thread::sleep(Duration::from_millis(80));
    app.poll_background();
    assert!(app.telnet_window.as_ref().unwrap().output.contains("echo:whoami"));
    app.close_record_window();
    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
}

#[test]
fn map_service_filters_and_country_selection() {
    let (_dir, mut app) = temp_app();
    app.open_map();
    assert!(app.map_window);
    app.select_map_service(nesca_rs::analytics::MapService::Ssh);
    app.select_map_country(Some("RU".into()));
    assert_eq!(app.map_service, nesca_rs::analytics::MapService::Ssh);
    assert_eq!(app.map_selected_country.as_deref(), Some("RU"));
    app.open_map();
    assert!(!app.map_window);
    app.toggle_net_window();
    assert!(app.net_window);
    app.open_map();
    assert!(app.map_window && !app.net_window);
    app.open_map();
    assert!(!app.map_window);
}

#[test]
fn telnet_console_handles_unreachable_host() {
    let (_dir, mut app) = temp_app();
    // Reserve a closed local port.
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let rec = record(Category::Telnet, "127.0.0.1", port);
    app.open_record(&rec);
    assert!(app.telnet_window.is_none());
    assert!(app.logs.iter().any(|l| l.text.contains("[Telnet]")));
    let _ = net::connect_tcp("127.0.0.1", port, Duration::from_millis(100));
}

#[test]
fn ftp_browser_lists_previews_downloads_and_navigates() {
    use std::io::{BufRead, BufReader};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_server = Arc::clone(&stop);
    let server = thread::spawn(move || {
        while !stop_server.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((control, _)) => {
                    let worker_stop = Arc::clone(&stop_server);
                    thread::spawn(move || {
                        let mut reader = BufReader::new(control.try_clone().unwrap());
                        let mut writer = control;
                        let mut cwd = "/".to_string();
                        let mut pending_data: Option<TcpListener> = None;
                        let _ = writer.write_all(b"220 mock ftp\r\n");
                        while !worker_stop.load(Ordering::Relaxed) {
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            let raw = line.trim_end_matches(['\r', '\n']).to_string();
                            let upper = raw.to_ascii_uppercase();
                            if upper.starts_with("USER ") {
                                let _ = writer.write_all(b"331 pass\r\n");
                            } else if upper.starts_with("PASS ") {
                                let _ = writer.write_all(b"230 ok\r\n");
                            } else if upper == "PWD" {
                                let _ = writer.write_all(format!("257 \"{cwd}\" is current\r\n").as_bytes());
                            } else if let Some(dir) = raw.strip_prefix("CWD ") {
                                let dir = dir.trim();
                                cwd = if dir.starts_with('/') { dir.to_string() } else { format!("{}/{}", cwd.trim_end_matches('/'), dir) };
                                let _ = writer.write_all(b"250 directory changed\r\n");
                            } else if upper == "EPSV" {
                                let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                                let dport = dl.local_addr().unwrap().port();
                                pending_data = Some(dl);
                                let _ = writer.write_all(format!("229 Entering Extended Passive Mode (|||{dport}|)\r\n").as_bytes());
                            } else if upper.starts_with("MLSD") {
                                let _ = writer.write_all(b"150 data\r\n");
                                if let Some(dl) = pending_data.take() {
                                    if let Ok((mut data, _)) = dl.accept() {
                                        let listing = if cwd == "/secret" {
                                            "type=file;size=8; config.txt\r\n"
                                        } else {
                                            "type=dir;modify=20260101120000; secret\r\ntype=file;size=5; hello.txt\r\n"
                                        };
                                        let _ = data.write_all(listing.as_bytes());
                                    }
                                }
                                let _ = writer.write_all(b"226 done\r\n");
                            } else if let Some(path) = raw.strip_prefix("RETR ") {
                                let _ = writer.write_all(b"150 data\r\n");
                                if let Some(dl) = pending_data.take() {
                                    if let Ok((mut data, _)) = dl.accept() {
                                        let body: &[u8] = if path.ends_with("config.txt") { b"config=1" } else { b"hello" };
                                        let _ = data.write_all(body);
                                    }
                                }
                                let _ = writer.write_all(b"226 done\r\n");
                            } else if upper == "QUIT" {
                                let _ = writer.write_all(b"221 bye\r\n");
                                break;
                            } else {
                                let _ = writer.write_all(b"500 unknown\r\n");
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let (_dir, mut app) = temp_app();
    app.output_dir = _dir.path().join("results");
    let rec = record(Category::Ftp, "127.0.0.1", port);
    app.open_record(&rec);
    assert!(app.ftp_window.is_some());
    assert!(app.logs.iter().any(|l| l.text.contains("[FTP] Opening browser")));

    let wait_idle = |app: &mut AppState| {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            app.poll_background();
            if app.ftp_window.as_ref().is_some_and(|v| !v.busy) {
                break;
            }
            assert!(Instant::now() < deadline, "FTP operation timeout");
            thread::sleep(Duration::from_millis(20));
        }
    };
    wait_idle(&mut app);
    let view = app.ftp_window.as_ref().unwrap();
    assert_eq!(view.cwd, "/");
    assert_eq!(view.entries.len(), 2);
    assert!(view.entries[0].is_dir && view.entries[0].name == "secret");
    assert_eq!(view.entries[1].name, "hello.txt");
    assert_eq!(view.entries[1].size, Some(5));

    // Preview text file.
    let hello_idx = app.ftp_window.as_ref().unwrap().entries.iter().position(|e| e.name == "hello.txt").unwrap();
    app.ftp_window.as_mut().unwrap().selected = Some(hello_idx);
    app.ftp_open_selected();
    wait_idle(&mut app);
    match app.ftp_window.as_ref().unwrap().preview.as_ref().unwrap() {
        FtpPreview::Text(text) => assert_eq!(text, "hello"),
        other => panic!("unexpected preview: {other:?}"),
    }

    // Download text file.
    app.ftp_window.as_mut().unwrap().selected = Some(hello_idx);
    app.ftp_download_selected();
    wait_idle(&mut app);
    let downloaded = app.output_dir.join("downloads").join(format!("127.0.0.1_{port}")).join("hello.txt");
    assert_eq!(std::fs::read(&downloaded).unwrap(), b"hello");
    assert!(app.logs.iter().any(|l| l.text.contains("[FTP] Downloaded hello.txt")));

    // Navigate into directory and back up.
    let secret_idx = app.ftp_window.as_ref().unwrap().entries.iter().position(|e| e.name == "secret").unwrap();
    app.ftp_window.as_mut().unwrap().selected = Some(secret_idx);
    app.ftp_open_selected();
    wait_idle(&mut app);
    assert_eq!(app.ftp_window.as_ref().unwrap().cwd, "/secret");
    assert!(app.ftp_window.as_ref().unwrap().entries.iter().any(|e| e.name == "config.txt"));
    app.ftp_up();
    wait_idle(&mut app);
    assert_eq!(app.ftp_window.as_ref().unwrap().cwd, "/");

    app.close_record_window();
    assert!(app.ftp_window.is_none());
    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
}
