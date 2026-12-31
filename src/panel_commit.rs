use crate::state::{AppState, SettingsUpdateError};
use serde_json::json;
pub(crate) fn storage_error(_error: String) -> (&'static str, String) {
    tracing::error!("Failed to persist Parsa state");
    (
        "500 Internal Server Error",
        json!({"error": "Failed to save state to disk"}).to_string(),
    )
}

pub(crate) fn commit_panel_change(
    state: &AppState,
    update: impl FnOnce(&mut crate::state::PersistedSettings) -> Result<(), &'static str>,
    response: impl FnOnce() -> String,
) -> (&'static str, String) {
    match state.commit_settings_update(update) {
        Ok(()) => ("200 OK", response()),
        Err(SettingsUpdateError::Invalid(msg)) => {
            ("400 Bad Request", json!({"error":msg}).to_string())
        }
        Err(SettingsUpdateError::Storage(error)) => storage_error(error),
    }
}

pub(crate) fn worker_error(error: crate::state::WorkerError) -> (&'static str, String) {
    use crate::state::WorkerError;
    let (status, detail) = match error {
        WorkerError::Busy => ("503 Service Unavailable", "Worker busy. Try again."),
        WorkerError::Stopped => (
            "500 Internal Server Error",
            "Worker stopped before completing the operation.",
        ),
    };
    (status, json!({"error":detail}).to_string())
}
