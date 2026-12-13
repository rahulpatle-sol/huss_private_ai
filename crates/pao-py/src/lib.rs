//! Python bindings. Secrets stay in Rust: token maps are held by release id, never returned.
use ::pao_core::{
    Core as Inner, SCOPE_EGRESS, api::dispatch, consent::Decision, error::Error, vault::Domain,
};
use pyo3::{
    exceptions::{PyPermissionError, PyRuntimeError, PyValueError},
    prelude::*,
    types::PyBytes,
};
use std::{path::Path, str::FromStr};

fn to_py(e: Error) -> PyErr {
    match e {
        Error::Denied(m) => PyPermissionError::new_err(m),
        Error::BadDomain(_) | Error::UnknownId(_) | Error::NotFound(_) => {
            PyValueError::new_err(e.to_string())
        }
        other => PyRuntimeError::new_err(other.to_string()),
    }
}

fn verdict(d: Decision) -> &'static str {
    match d {
        Decision::Allow => "allow",
        Decision::Deny(_) => "deny",
    }
}

#[pyclass(module = "pao_core", unsendable)]
struct Core(Inner);

#[pymethods]
impl Core {
    #[staticmethod]
    fn open(dir: &str, passphrase: &str) -> PyResult<Self> {
        Inner::open(Path::new(dir), passphrase)
            .map(Core)
            .map_err(to_py)
    }

    fn put(&mut self, domain: &str, kind: &str, data: &[u8]) -> PyResult<String> {
        let domain = Domain::from_str(domain).map_err(to_py)?;
        self.0.put(domain, kind, data).map_err(to_py)
    }

    fn get<'py>(&self, py: Python<'py>, record_id: &str) -> PyResult<Bound<'py, PyBytes>> {
        let data = self.0.get(record_id).map_err(to_py)?;
        Ok(PyBytes::new(py, &data))
    }

    fn read<'py>(
        &mut self,
        py: Python<'py>,
        grant_id: &str,
        record_id: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let data = self.0.read(grant_id, record_id).map_err(to_py)?;
        Ok(PyBytes::new(py, &data))
    }

    #[pyo3(signature = (requester, scopes, purpose, ttl_s=600))]
    fn request_grant(
        &mut self,
        requester: &str,
        scopes: Vec<String>,
        purpose: &str,
        ttl_s: i64,
    ) -> PyResult<String> {
        self.0
            .request_grant(requester, scopes, purpose, ttl_s)
            .map_err(to_py)
    }

    fn approve(&mut self, pending_id: &str) -> PyResult<String> {
        self.0.approve(pending_id).map_err(to_py)
    }

    fn deny(&mut self, pending_id: &str) -> PyResult<()> {
        self.0.deny(pending_id).map_err(to_py)
    }

    fn revoke(&mut self, grant_id: &str) -> PyResult<()> {
        self.0.revoke(grant_id).map_err(to_py)
    }

    fn check(&mut self, grant_id: &str, scope: &str) -> PyResult<&'static str> {
        self.0.check(grant_id, scope).map(verdict).map_err(to_py)
    }

    /// Returns (release_id, redacted_text). Raises PermissionError without a live grant.
    fn release(&mut self, grant_id: &str, text: &str) -> PyResult<(String, String)> {
        self.0.release(grant_id, text).map_err(to_py)
    }

    fn rehydrate(&mut self, release_id: &str, text: &str) -> PyResult<String> {
        self.0.rehydrate(release_id, text).map_err(to_py)
    }

    /// Everything else (chat, search, skills, models, policy, actions, backup...) as JSON in, JSON out.
    /// Same dispatcher the local UI uses, so tests exercise the real paths.
    fn call(&mut self, method: &str, params_json: &str) -> PyResult<String> {
        let params: serde_json::Value =
            serde_json::from_str(params_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
        dispatch(&mut self.0, method, &params)
            .map(|v| v.to_string())
            .map_err(to_py)
    }

    fn verify_audit(&self) -> PyResult<bool> {
        self.0.verify_audit().map_err(to_py)
    }
}

#[pymodule(name = "pao_core")]
fn init(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Core>()?;
    m.add("EGRESS_SCOPE", SCOPE_EGRESS)?;
    Ok(())
}
