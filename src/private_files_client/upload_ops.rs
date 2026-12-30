//! Upload operations for private files
//!
//! This module contains methods for uploading files for private scanning,
//! including both regular and large file uploads.

use super::{PrivateFilesClient, Result};
use crate::files::client::{MAX_DIRECT_UPLOAD_SIZE, upload_url_endpoint};
use crate::private_files::{PrivateFileUploadParams, PrivateFileUploadResponse, UploadUrlResponse};

impl<'a> PrivateFilesClient<'a> {
    /// Upload a file for private scanning (up to 650MB)
    ///
    /// POST /private/files
    ///
    /// The file contents should be provided as bytes. Files larger than 32MB are
    /// sent to a one-time upload URL, as VirusTotal requires.
    pub async fn upload_file(
        &self,
        file_data: &[u8],
        params: Option<PrivateFileUploadParams>,
    ) -> Result<PrivateFileUploadResponse> {
        if file_data.len() > MAX_DIRECT_UPLOAD_SIZE {
            let password = params
                .as_ref()
                .and_then(|params| params.password.as_deref());
            let upload_url = self.create_upload_url_with_password(password).await?.data;
            return self
                .upload_large_file_with_params(&upload_url, file_data, params)
                .await;
        }

        let form = self.build_upload_form(file_data, params)?;
        self.client.post_multipart("private/files", form).await
    }

    fn build_upload_form(
        &self,
        file_data: &[u8],
        params: Option<PrivateFileUploadParams>,
    ) -> Result<reqwest::multipart::Form> {
        let form = reqwest::multipart::Form::new().part(
            "file",
            reqwest::multipart::Part::bytes(file_data.to_vec()).file_name("file"),
        );
        match params {
            Some(params) => self.add_upload_params_to_form(form, params),
            None => Ok(form),
        }
    }

    /// Helper method to add upload parameters to multipart form
    fn add_upload_params_to_form(
        &self,
        mut form: reqwest::multipart::Form,
        params: PrivateFileUploadParams,
    ) -> Result<reqwest::multipart::Form> {
        form = self.add_sandbox_params(form, &params);
        form = self.add_execution_params(form, &params);
        form = self.add_storage_params(form, &params);
        form = self.add_interaction_params(form, &params);
        Ok(form)
    }

    /// Add sandbox-related parameters to form
    fn add_sandbox_params(
        &self,
        mut form: reqwest::multipart::Form,
        params: &PrivateFileUploadParams,
    ) -> reqwest::multipart::Form {
        if let Some(disable_sandbox) = params.disable_sandbox {
            form = form.text("disable_sandbox", disable_sandbox.to_string());
        }
        if let Some(enable_internet) = params.enable_internet {
            form = form.text("enable_internet", enable_internet.to_string());
        }
        if let Some(intercept_tls) = params.intercept_tls {
            form = form.text("intercept_tls", intercept_tls.to_string());
        }
        form
    }

    /// Add execution-related parameters to form
    fn add_execution_params(
        &self,
        mut form: reqwest::multipart::Form,
        params: &PrivateFileUploadParams,
    ) -> reqwest::multipart::Form {
        if let Some(command_line) = &params.command_line {
            form = form.text("command_line", command_line.clone());
        }
        if let Some(password) = &params.password {
            form = form.text("password", password.clone());
        }
        form
    }

    /// Add storage-related parameters to form
    fn add_storage_params(
        &self,
        mut form: reqwest::multipart::Form,
        params: &PrivateFileUploadParams,
    ) -> reqwest::multipart::Form {
        if let Some(retention_period_days) = params.retention_period_days {
            form = form.text("retention_period_days", retention_period_days.to_string());
        }
        if let Some(storage_region) = &params.storage_region {
            form = form.text("storage_region", storage_region.clone());
        }
        form
    }

    /// Add interaction-related parameters to form
    fn add_interaction_params(
        &self,
        mut form: reqwest::multipart::Form,
        params: &PrivateFileUploadParams,
    ) -> reqwest::multipart::Form {
        if let Some(interaction_sandbox) = &params.interaction_sandbox {
            form = form.text("interaction_sandbox", interaction_sandbox.clone());
        }
        if let Some(interaction_timeout) = params.interaction_timeout {
            form = form.text("interaction_timeout", interaction_timeout.to_string());
        }
        if let Some(locale) = &params.locale {
            form = form.text("locale", locale.clone());
        }
        form
    }

    /// Create an upload URL for large files (>32MB, up to 650MB)
    ///
    /// GET /private/files/upload_url
    ///
    /// Each URL accepts one upload. Pass it to `upload_large_file`.
    pub async fn create_upload_url(&self) -> Result<UploadUrlResponse> {
        self.create_upload_url_with_password(None).await
    }

    /// Create an upload URL for a large password-protected archive or document
    ///
    /// GET /private/files/upload_url?password={password}
    pub async fn create_upload_url_with_password(
        &self,
        password: Option<&str>,
    ) -> Result<UploadUrlResponse> {
        self.client
            .get_upload_url(&upload_url_endpoint("private/files", password))
            .await
    }

    /// Upload a large file using the upload URL
    ///
    /// POSTs the file to a URL obtained from `create_upload_url`.
    pub async fn upload_large_file(
        &self,
        upload_url: &str,
        file_data: &[u8],
    ) -> Result<PrivateFileUploadResponse> {
        self.upload_large_file_with_params(upload_url, file_data, None)
            .await
    }

    /// Upload a large file using the upload URL, with the options of `upload_file`
    ///
    /// For a password-protected file, also pass the password to
    /// `create_upload_url_with_password`: that is where VirusTotal documents it for
    /// large files.
    pub async fn upload_large_file_with_params(
        &self,
        upload_url: &str,
        file_data: &[u8],
        params: Option<PrivateFileUploadParams>,
    ) -> Result<PrivateFileUploadResponse> {
        let form = self.build_upload_form(file_data, params)?;
        self.client.post_large_multipart(upload_url, form).await
    }
}
