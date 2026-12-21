use super::{GtiClient, Indicator, IocKind};
use crate::error::{Error, Result};
use async_compression::tokio::bufread::BzDecoder;
use futures_util::TryStreamExt;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio_util::io::StreamReader;

/// A truncated package is an error. Commit the hour only after reaching clean EOF.
pub struct DeltaReader {
    input: Box<dyn AsyncBufRead + Unpin + Send>,
    pending: Vec<u8>,
    failed: bool,
}

impl DeltaReader {
    fn new(input: impl AsyncBufRead + Unpin + Send + 'static) -> Self {
        let mut decoder = BzDecoder::new(input);
        decoder.multiple_members(true);
        Self {
            input: Box::new(BufReader::new(decoder)),
            pending: Vec::new(),
            failed: false,
        }
    }

    /// Cancellation preserves partially read records. After an error, discard
    /// this reader and retry the package from its beginning.
    pub async fn next_indicator(&mut self) -> Result<Option<Indicator>> {
        const MAX_LINE: u64 = 8 * 1024 * 1024;
        if self.failed {
            return Err(Error::bad_request("GTI package reader failed"));
        }
        // read_until appends any bytes consumed before cancellation to pending.
        let read = (&mut self.input)
            .take(MAX_LINE + 1 - self.pending.len() as u64)
            .read_until(b'\n', &mut self.pending)
            .await;
        self.failed = true;
        read.map_err(|_| Error::Io {
            message: "Invalid or incomplete GTI package".into(),
        })?;
        if self.pending.len() as u64 > MAX_LINE {
            return Err(Error::bad_request("GTI record exceeds 8 MiB"));
        }
        let record = if self.pending.is_empty() {
            None
        } else {
            Some(serde_json::from_slice(&self.pending)?)
        };
        self.pending.clear();
        self.failed = false;
        Ok(record)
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    const ROW: &[u8] =
        br#"{"id":"example.org","type":"domain","attributes":{"last_modification_date":1}}"#;

    #[tokio::test]
    async fn cancellation_keeps_the_final_unterminated_record() {
        let (mut writer, reader) = tokio::io::duplex(256);
        let mut stream = DeltaReader {
            input: Box::new(BufReader::new(reader)),
            pending: Vec::new(),
            failed: false,
        };
        writer.write_all(ROW).await.unwrap();
        tokio::select! {
            biased;
            _ = stream.next_indicator() => panic!("expected to wait for EOF"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(stream.pending, ROW);
        drop(writer);
        assert_eq!(
            stream.next_indicator().await.unwrap().unwrap().id,
            "example.org"
        );
        assert!(stream.next_indicator().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn oversized_record_cannot_be_retried_as_a_shorter_record() {
        let mut stream = DeltaReader {
            input: Box::new(std::io::Cursor::new([b" ".as_slice(), ROW].concat())),
            pending: vec![b' '; 8 * 1024 * 1024],
            failed: false,
        };
        assert!(stream.next_indicator().await.is_err());
        assert!(stream.next_indicator().await.is_err());
    }
}
