use crate::{
    object_format::EncryptedObject,
    object_store::{MultipartUploadSession, ObjectMetadata, ObjectStore},
};
use camino::{Utf8Path, Utf8PathBuf};
use cordal_core::ids::{ObjectId, OpaqueIdError};
use std::{fs, io};

#[derive(Clone, Debug)]
pub struct LocalObjectStore {
    root: Utf8PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum LocalStoreError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("object format error: {0}")]
    ObjectFormat(#[from] crate::object_format::ObjectFormatError),
    #[error("opaque object id error: {0}")]
    OpaqueId(#[from] OpaqueIdError),
    #[error("store path is not valid UTF-8")]
    NonUtf8Path,
    #[error("multipart part numbers start at 1")]
    InvalidMultipartPart,
    #[error("multipart upload has no parts: {upload_id}")]
    EmptyMultipartUpload { upload_id: String },
    #[error("multipart upload object mismatch: expected {expected}, got {actual}")]
    MultipartObjectMismatch {
        expected: ObjectId,
        actual: ObjectId,
    },
}

impl LocalObjectStore {
    pub fn new(root: Utf8PathBuf) -> Self {
        Self { root }
    }

    fn objects_dir(&self) -> Utf8PathBuf {
        self.root.join("objects")
    }

    fn object_path(&self, object_id: &ObjectId) -> Utf8PathBuf {
        self.objects_dir()
            .join(format!("{}.json", object_id.as_str()))
    }

    fn multipart_dir(&self, session: &MultipartUploadSession) -> Utf8PathBuf {
        self.root.join("multipart").join(session.upload_id.as_str())
    }
}

impl ObjectStore for LocalObjectStore {
    type Error = LocalStoreError;

    fn put(&self, object: &EncryptedObject) -> Result<(), Self::Error> {
        fs::create_dir_all(self.objects_dir())?;
        fs::write(
            self.object_path(&object.object_id()?),
            object.to_json_bytes()?,
        )?;
        Ok(())
    }

    fn get(&self, object_id: &ObjectId) -> Result<EncryptedObject, Self::Error> {
        let bytes = fs::read(self.object_path(object_id))?;
        EncryptedObject::from_json_bytes(&bytes).map_err(Into::into)
    }

    fn head(&self, object_id: &ObjectId) -> Result<Option<ObjectMetadata>, Self::Error> {
        match fs::metadata(self.object_path(object_id)) {
            Ok(metadata) => Ok(Some(ObjectMetadata {
                object_id: object_id.clone(),
                encrypted_bytes: metadata.len(),
            })),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn delete(&self, object_id: &ObjectId) -> Result<(), Self::Error> {
        match fs::remove_file(self.object_path(object_id)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectId>, Self::Error> {
        let objects_dir = self.objects_dir();
        if !Utf8Path::new(objects_dir.as_str()).exists() {
            return Ok(Vec::new());
        }

        let mut object_ids = Vec::new();
        for entry in fs::read_dir(objects_dir)? {
            let path = Utf8PathBuf::from_path_buf(entry?.path())
                .map_err(|_| LocalStoreError::NonUtf8Path)?;
            let Some(file_name) = path.file_name() else {
                continue;
            };
            let Some(object_id) = file_name.strip_suffix(".json") else {
                continue;
            };
            if object_id.starts_with(prefix) {
                object_ids.push(ObjectId::parse(object_id.to_owned())?);
            }
        }
        object_ids.sort();
        Ok(object_ids)
    }

    fn begin_multipart_upload(
        &self,
        object_id: &ObjectId,
    ) -> Result<MultipartUploadSession, Self::Error> {
        let session = MultipartUploadSession {
            upload_id: format!("upl_{}", object_id.as_str()),
            object_id: object_id.clone(),
        };
        let multipart_dir = self.multipart_dir(&session);
        if Utf8Path::new(multipart_dir.as_str()).exists() {
            fs::remove_dir_all(&multipart_dir)?;
        }
        fs::create_dir_all(&multipart_dir)?;
        Ok(session)
    }

    fn put_multipart_part(
        &self,
        session: &MultipartUploadSession,
        part_number: u32,
        bytes: &[u8],
    ) -> Result<(), Self::Error> {
        if part_number == 0 {
            return Err(LocalStoreError::InvalidMultipartPart);
        }
        fs::create_dir_all(self.multipart_dir(session))?;
        fs::write(
            self.multipart_dir(session)
                .join(format!("{part_number:010}.part")),
            bytes,
        )?;
        Ok(())
    }

    fn complete_multipart_upload(
        &self,
        session: &MultipartUploadSession,
    ) -> Result<EncryptedObject, Self::Error> {
        let multipart_dir = self.multipart_dir(session);
        let mut part_paths = Vec::new();
        for entry in fs::read_dir(&multipart_dir)? {
            let path = Utf8PathBuf::from_path_buf(entry?.path())
                .map_err(|_| LocalStoreError::NonUtf8Path)?;
            part_paths.push(path);
        }
        if part_paths.is_empty() {
            return Err(LocalStoreError::EmptyMultipartUpload {
                upload_id: session.upload_id.clone(),
            });
        }
        part_paths.sort();

        let mut bytes = Vec::new();
        for path in part_paths {
            bytes.extend(fs::read(path)?);
        }
        let object = EncryptedObject::from_json_bytes(&bytes)?;
        let actual = object.object_id()?;
        if actual != session.object_id {
            return Err(LocalStoreError::MultipartObjectMismatch {
                expected: session.object_id.clone(),
                actual,
            });
        }
        self.put(&object)?;
        fs::remove_dir_all(multipart_dir)?;
        Ok(object)
    }

    fn abort_multipart_upload(&self, session: &MultipartUploadSession) -> Result<(), Self::Error> {
        let multipart_dir = self.multipart_dir(session);
        if Utf8Path::new(multipart_dir.as_str()).exists() {
            fs::remove_dir_all(multipart_dir)?;
        }
        Ok(())
    }

    fn object_paths(&self) -> Result<Vec<Utf8PathBuf>, Self::Error> {
        let objects_dir = self.objects_dir();
        if !Utf8Path::new(objects_dir.as_str()).exists() {
            return Ok(Vec::new());
        }

        let mut paths = Vec::new();
        for entry in fs::read_dir(objects_dir)? {
            let path = entry?.path();
            paths.push(Utf8PathBuf::from_path_buf(path).map_err(|_| LocalStoreError::NonUtf8Path)?);
        }
        paths.sort();
        Ok(paths)
    }
}
