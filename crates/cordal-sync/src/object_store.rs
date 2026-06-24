use crate::object_format::EncryptedObject;
use camino::Utf8PathBuf;
use cordal_core::ids::ObjectId;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectMetadata {
    pub object_id: ObjectId,
    pub encrypted_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultipartUploadSession {
    pub upload_id: String,
    pub object_id: ObjectId,
}

pub trait ObjectStore {
    type Error;

    fn put(&self, object: &EncryptedObject) -> Result<(), Self::Error>;
    fn get(&self, object_id: &ObjectId) -> Result<EncryptedObject, Self::Error>;
    fn head(&self, object_id: &ObjectId) -> Result<Option<ObjectMetadata>, Self::Error>;
    fn delete(&self, object_id: &ObjectId) -> Result<(), Self::Error>;
    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectId>, Self::Error>;
    fn begin_multipart_upload(
        &self,
        object_id: &ObjectId,
    ) -> Result<MultipartUploadSession, Self::Error>;
    fn put_multipart_part(
        &self,
        session: &MultipartUploadSession,
        part_number: u32,
        bytes: &[u8],
    ) -> Result<(), Self::Error>;
    fn complete_multipart_upload(
        &self,
        session: &MultipartUploadSession,
    ) -> Result<EncryptedObject, Self::Error>;
    fn abort_multipart_upload(&self, session: &MultipartUploadSession) -> Result<(), Self::Error>;
    fn object_paths(&self) -> Result<Vec<Utf8PathBuf>, Self::Error>;
}
