use super::{GtiClient, Indicator, IocKind};
use crate::error::{Error, Result};
use async_compression::tokio::bufread::BzDecoder;
use futures_util::TryStreamExt;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio_util::io::StreamReader;

/// A truncated package is an error. Commit the hour only after reaching clean EOF.
pub struct DeltaReader {
    input: Box<dyn AsyncBufRead + Unpin + Send>,
}

impl DeltaReader {
    fn new(input: impl AsyncBufRead + Unpin + Send + 'static) -> Self {
        let mut decoder = BzDecoder::new(input);
        decoder.multiple_members(true);
        Self {
            input: Box::new(BufReader::new(decoder)),
        }
    }

    pub async fn next_indicator(&mut self) -> Result<Option<Indicator>> {
        const MAX_LINE: u64 = 8 * 1024 * 1024;
        let mut line = Vec::new();
        let count = (&mut self.input)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut line)
            .await
            .map_err(|_| Error::Io {
                message: "Invalid or incomplete GTI package".into(),
            })?;
        if count == 0 {
            return Ok(None);
        }
        if count as u64 > MAX_LINE {
            return Err(Error::bad_request("GTI record exceeds 8 MiB"));
        }
        Ok(Some(serde_json::from_slice(&line)?))
    }
}
impl GtiClient {
    /// UTC hour, formatted YYYYMMDDHH. Packages trail real time by two hours.
    pub async fn deltas(&self, hour: &str, kind: IocKind) -> Result<DeltaReader> {
        if hour.len() != 10 || !hour.bytes().all(|b| b.is_ascii_digit()) || &hour[8..] > "23" {
            return Err(Error::bad_request("Invalid GTI hour"));
        }
        let path = format!(
            "collections/sync/ioc-deltas/{hour}?ioc_type={}",
            kind.singular()
        );
        let response = self.0.gti_response(&path).await?;
        let stream = response.bytes_stream().map_err(std::io::Error::other);
        Ok(DeltaReader::new(StreamReader::new(stream)))
    }
}
