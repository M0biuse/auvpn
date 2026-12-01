//! The Windows service: registration, control and the dispatcher.
//!
//! The service runs as LocalSystem because WinDivert needs Administrator and
//! the app must stay unprivileged.

use crate::engine::Engine;
use crate::pipe;
use std::ffi::OsString;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// The name of the service in the SCM.
pub const SERVICE_NAME: &str = "AUVPNAntiDPI";
/// The name the user sees in the services list.
pub const DISPLAY_NAME: &str = "AUVPN Anti-DPI (обход DPI)";

/// Register the service: it starts with Windows and runs as LocalSystem.
pub fn install() -> anyhow::Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let exe = std::env::current_exe()?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![],
        dependencies: vec![],
        // None means LocalSystem.
        account_name: None,
        account_password: None,
    };
    manager.create_service(&info, ServiceAccess::CHANGE_CONFIG)?;
    Ok(())
}

/// Remove the service.
pub fn uninstall() -> anyhow::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS | ServiceAccess::STOP,
    )?;
    // A running service must be stopped before it can be deleted.
    let _ = service.stop();
    service.delete()?;
    Ok(())
}

/// Start the service.
pub fn start() -> anyhow::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
    service.start(&[] as &[&str])?;
    Ok(())
}

/// Stop the service.
pub fn stop() -> anyhow::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    service.stop()?;
    Ok(())
}

/// What the service currently does.
pub fn status() -> anyhow::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)?;
    let status = service.query_status()?;
    let state = match status.current_state {
        ServiceState::Stopped => "остановлена",
        ServiceState::StartPending => "запускается",
        ServiceState::StopPending => "останавливается",
        ServiceState::Running => "работает",
        ServiceState::Paused => "приостановлена",
        ServiceState::PausePending => "приостанавливается",
        ServiceState::ContinuePending => "возобновляется",
    };
    println!("{SERVICE_NAME}: {state}");
    Ok(())
}

/// Run the service under the SCM.
pub fn run_service() -> anyhow::Result<()> {
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let status_handle = service_control_handler::register(SERVICE_NAME, move |control| {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    })?;
    let running = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::NO_ERROR,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    status_handle.set_service_status(running.clone())?;
    let engine = Arc::new(Engine::new());
    pipe::spawn(Arc::clone(&engine));
    // The list of the pipe decides who may talk to the service: it belongs
    // in the log, because a pipe the app cannot open is a broken module.
    crate::runner::log_line(&format!("pipe acl: {}", crate::acl::summary()));
    // The SCM sends the stop command; the pipe thread dies with the process.
    let _ = stop_rx.recv();
    // The adapter must get its DNS servers back before the process ends: the
    // local resolver dies with the service.
    engine.shutdown();
    let stopped = ServiceStatus { current_state: ServiceState::Stopped, ..running };
    status_handle.set_service_status(stopped)?;
    Ok(())
}

/// Run the service in the foreground — for development and for checks.
pub fn run_console() -> anyhow::Result<()> {
    let engine = Arc::new(Engine::new());
    pipe::spawn(engine);
    println!("AUVPN Anti-DPI: the pipe is up, press Ctrl+C to stop");
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// The SCM entry point.
pub extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    if let Err(e) = run_service() {
        eprintln!("AUVPN Anti-DPI service: {e:#}");
    }
}

/// Hand the control over to the SCM.
pub fn dispatch() -> anyhow::Result<()> {
    service_dispatcher::start(SERVICE_NAME, service_main)?;
    Ok(())
}
