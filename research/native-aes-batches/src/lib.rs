//! Research-only AES-GCM batch experiment. No production DCF integration.
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use pyo3::{
    create_exception,
    exceptions::PyException,
    prelude::*,
    types::{PyBytes, PyList, PyTuple},
};
use zeroize::Zeroizing;

const AAD: &[u8] = b"django-cryptic-fields:raw:v1:aes-256-gcm";
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const OVERHEAD: usize = NONCE_BYTES + TAG_BYTES;
const MAX_ITEMS: usize = 1024;
// Includes authenticated DCF framing above the 16 MiB logical value ceiling.
const MAX_ITEM_BYTES: usize = 16 * 1024 * 1024 + 512;
const MAX_BATCH_BYTES: usize = 64 * 1024 * 1024;

create_exception!(dcf_native_aes_research, NativeBatchError, PyException);

#[derive(Clone, Copy)]
struct Failure(Option<usize>, &'static str);

impl From<Failure> for PyErr {
    fn from(failure: Failure) -> Self {
        NativeBatchError::new_err((failure.0, failure.1))
    }
}

type Buffer = Zeroizing<Vec<u8>>;

/// Snapshot actual Python buffers only, checking complete bounded admission first.
/// No Python callback is used after detaching from the interpreter.
fn snapshot(values: &Bound<'_, PyTuple>, encrypt: bool) -> PyResult<Vec<Buffer>> {
    let count = values.len();
    if count > MAX_ITEMS {
        return Err(Failure(None, "operation_failed").into());
    }
    let (mut input_size, mut output_size) = (0usize, 0usize);
    for (index, item) in values.iter().enumerate() {
        let bytes = item.cast::<PyBytes>().map_err(|_| {
            pyo3::exceptions::PyTypeError::new_err("Native batch item must be bytes.")
        })?;
        let size = bytes.as_bytes().len();
        if size > MAX_ITEM_BYTES + if encrypt { 0 } else { OVERHEAD } {
            return Err(Failure(Some(index), "operation_failed").into());
        }
        input_size += size;
        let result_size = if encrypt {
            size + OVERHEAD
        } else {
            size.saturating_sub(OVERHEAD)
        };
        output_size += result_size;
        if input_size > MAX_BATCH_BYTES || output_size > MAX_BATCH_BYTES {
            return Err(Failure(None, "operation_failed").into());
        }
    }
    values
        .iter()
        .map(|item| {
            let bytes = item.cast::<PyBytes>().map_err(|_| {
                pyo3::exceptions::PyTypeError::new_err("Native batch item must be bytes.")
            })?;
            Ok(Zeroizing::new(bytes.as_bytes().to_vec()))
        })
        .collect()
}

/// Only an isolated benchmark harness uses this class. Production DCF does not import it.
#[pyclass(frozen)]
struct NativeAes {
    cipher: Aes256Gcm,
}

#[pymethods]
impl NativeAes {
    #[new]
    fn new(key: &Bound<'_, PyBytes>) -> PyResult<Self> {
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| {
            pyo3::exceptions::PyValueError::new_err("Invalid native AES key configuration.")
        })?;
        Ok(Self { cipher })
    }

    fn encrypt_many<'py>(
        &self,
        py: Python<'py>,
        values: &Bound<'py, PyTuple>,
    ) -> PyResult<Bound<'py, PyList>> {
        let inputs = snapshot(values, true)?;
        let outputs = py.detach(|| self.encrypt(inputs))?;
        PyList::new(py, outputs.iter().map(|value| PyBytes::new(py, value)))
    }

    fn decrypt_many<'py>(
        &self,
        py: Python<'py>,
        values: &Bound<'py, PyTuple>,
    ) -> PyResult<Bound<'py, PyList>> {
        let inputs = snapshot(values, false)?;
        let outputs = py.detach(|| self.decrypt(inputs))?;
        PyList::new(py, outputs.iter().map(|value| PyBytes::new(py, value)))
    }
}

impl NativeAes {
    #[allow(
        clippy::chunks_exact_to_as_chunks,
        reason = "Preserve the measured nonce slicing path in this research crate."
    )]
    fn encrypt(&self, inputs: Vec<Buffer>) -> Result<Vec<Buffer>, Failure> {
        // Independent random 96-bit nonce bytes for every input, including repeats.
        // One bounded OS RNG request; never substitute deterministic RNG on error.
        let mut nonces = vec![0u8; inputs.len() * NONCE_BYTES];
        getrandom::fill(&mut nonces).map_err(|_| Failure(None, "backend_unavailable"))?;
        inputs
            .into_iter()
            .zip(nonces.chunks_exact(NONCE_BYTES))
            .enumerate()
            .map(|(index, (input, nonce_bytes))| {
                let nonce = Nonce::try_from(nonce_bytes)
                    .map_err(|_| Failure(Some(index), "operation_failed"))?;
                let encrypted = self
                    .cipher
                    .encrypt(
                        &nonce,
                        Payload {
                            msg: &input,
                            aad: AAD,
                        },
                    )
                    .map_err(|_| Failure(Some(index), "operation_failed"))?;
                let mut output =
                    Zeroizing::new(Vec::with_capacity(nonce_bytes.len() + encrypted.len()));
                output.extend_from_slice(nonce_bytes);
                output.extend_from_slice(&encrypted);
                Ok(output)
            })
            .collect()
    }

    fn decrypt(&self, inputs: Vec<Buffer>) -> Result<Vec<Buffer>, Failure> {
        inputs
            .into_iter()
            .enumerate()
            .map(|(index, input)| {
                if input.len() < OVERHEAD {
                    return Err(Failure(Some(index), "invalid_ciphertext"));
                }
                let (nonce_bytes, body) = input.split_at(NONCE_BYTES);
                let nonce = Nonce::try_from(nonce_bytes)
                    .map_err(|_| Failure(Some(index), "invalid_ciphertext"))?;
                let output = self
                    .cipher
                    .decrypt(
                        &nonce,
                        Payload {
                            msg: body,
                            aad: AAD,
                        },
                    )
                    .map_err(|_| Failure(Some(index), "invalid_ciphertext"))?;
                Ok(Zeroizing::new(output))
            })
            .collect()
    }
}

#[pymodule]
fn dcf_native_aes_research(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<NativeAes>()?;
    module.add(
        "NativeBatchError",
        module.py().get_type::<NativeBatchError>(),
    )?;
    Ok(())
}
