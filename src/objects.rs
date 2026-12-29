use crate::common::null_as_default;
use serde::de::{Visitor, value::MapDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::marker::PhantomData;

#[derive(Debug, Clone, Serialize)]
pub struct Object<T> {
    #[serde(rename = "type")]
    pub object_type: String,
    pub id: String,
    pub links: Option<Links>,
    pub attributes: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationships: Option<HashMap<String, Relationship>>,
}

/// The API leaves `attributes` out of some replies, such as a newly created graph.
/// Those decode as if `attributes` were empty, so a type with required attributes
/// still reports which one is missing.
impl<'de, T> Deserialize<'de> for Object<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(bound(deserialize = "T: Deserialize<'de>"))]
        struct Wire<T> {
            #[serde(rename = "type")]
            object_type: String,
            id: String,
            links: Option<Links>,
            /// The outer `None` is a missing field, the inner one an explicit `null`
            #[serde(default, deserialize_with = "present")]
            attributes: Option<Option<T>>,
            relationships: Option<HashMap<String, Relationship>>,
        }

        fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
        where
            D: Deserializer<'de>,
            T: Deserialize<'de>,
        {
            Option::deserialize(deserializer).map(Some)
        }

        let wire = Wire::<T>::deserialize(deserializer)?;
        let attributes = match wire.attributes {
            Some(Some(attributes)) => attributes,
            absent => T::deserialize(NoAttributes {
                null: absent.is_some(),
                error: PhantomData,
            })?,
        };
        Ok(Self {
            object_type: wire.object_type,
            id: wire.id,
            links: wire.links,
            attributes,
            relationships: wire.relationships,
        })
    }
}

/// Stands for attributes that are missing or `null`: `None` for an optional type and an
/// empty map for a struct. A type that takes any value sees whether there was a `null`.
struct NoAttributes<E> {
    null: bool,
    error: PhantomData<E>,
}

impl<'de, E: serde::de::Error> Deserializer<'de> for NoAttributes<E> {
    type Error = E;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, E> {
        if self.null {
            visitor.visit_unit()
        } else {
            self.deserialize_map(visitor)
        }
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, E> {
        visitor.visit_map(MapDeserializer::new(std::iter::empty::<(&str, &str)>()))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, E> {
        self.deserialize_map(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, E> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, E> {
        visitor.visit_none()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        unit unit_struct seq tuple tuple_struct enum identifier
        ignored_any
    }
}

/// Take a single object out of its `{"data": {...}}` envelope.
///
/// The documented "create a Livehunt ruleset" reply puts `type`, `id` and `links`
/// beside `data`, so they are copied in when `data` has no identity of its own.
/// A value without an envelope is returned unchanged.
pub(crate) fn unwrap_object(value: Value) -> Value {
    let Value::Object(mut outer) = value else {
        return value;
    };
    match outer.remove("data") {
        Some(Value::Object(mut data)) => {
            if !data.contains_key("id") && outer.contains_key("id") {
                for key in ["type", "id", "links"] {
                    if let Some(value) = outer.remove(key) {
                        data.insert(key.to_string(), value);
                    }
                }
            }
            Value::Object(data)
        }
        Some(other) => {
            outer.insert("data".to_string(), other);
            Value::Object(outer)
        }
        None => Value::Object(outer),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Links {
    /// Empty when the API sends no link
    #[serde(rename = "self", default, deserialize_with = "null_as_default")]
    pub self_link: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Relationship {
    OneToOne(OneToOneRelationship),
    OneToMany(OneToManyRelationship),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OneToOneRelationship {
    pub data: ObjectDescriptor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OneToManyRelationship {
    /// Empty when the API sends `null` for an object that doesn't exist
    #[serde(deserialize_with = "null_as_default")]
    pub data: Vec<ObjectDescriptorOrError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<CollectionMeta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectDescriptor {
    #[serde(rename = "type")]
    pub object_type: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ObjectDescriptorOrError {
    Descriptor(ObjectDescriptor),
    Error {
        error: RelationshipError,
        id: String,
        #[serde(rename = "type")]
        object_type: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelationshipError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectResponse<T> {
    pub data: Object<T>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchRequest<T> {
    pub data: PatchData<T>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchData<T> {
    #[serde(rename = "type")]
    pub object_type: String,
    pub id: String,
    pub attributes: T,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Collection<T> {
    pub data: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<CollectionMeta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<Links>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
}

pub struct CollectionIterator<'a, T> {
    client: &'a crate::Client,
    url: String,
    cursor: Option<String>,
    finished: bool,
    limit: Option<u32>,
    pagination: crate::pagination::PaginationState,
    _phantom: PhantomData<T>,
}

impl<'a, T> CollectionIterator<'a, T>
where
    T: for<'de> Deserialize<'de> + Clone,
{
    pub fn new(client: &'a crate::Client, url: impl Into<String>) -> Self {
        Self {
            client,
            url: url.into(),
            cursor: None,
            finished: false,
            limit: None,
            pagination: crate::pagination::PaginationState::default(),
            _phantom: PhantomData,
        }
    }

    pub fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Bound pages and total items. Defaults are 1,000 pages and 1,000,000 items.
    /// Exceeding either bound returns an error instead of a partial collection.
    pub fn with_bounds(
        mut self,
        max_pages: std::num::NonZeroUsize,
        max_items: std::num::NonZeroUsize,
    ) -> Self {
        self.pagination.set_bounds(max_pages, max_items);
        self
    }

    pub async fn next_batch(&mut self) -> crate::Result<Vec<T>> {
        if self.finished {
            return Ok(Vec::new());
        }

        let effective_cursor = self
            .cursor
            .clone()
            .or_else(|| crate::pagination::endpoint_cursor(&self.url));
        self.pagination
            .before_request(effective_cursor.as_deref())?;
        let url = crate::pagination::page_url(&self.url, self.cursor.as_deref(), self.limit)?;

        let response: Collection<T> = self.client.get_related(&url).await?;

        let items = response.data;
        let next = response
            .meta
            .and_then(|meta| meta.cursor)
            .filter(|cursor| !cursor.is_empty());
        self.pagination.record(items.len(), next.as_deref())?;
        self.finished = next.is_none();
        self.cursor = next;

        Ok(items)
    }

    pub async fn collect_all(mut self) -> crate::Result<Vec<T>> {
        let mut all_items = Vec::new();

        while !self.finished {
            let batch = self.next_batch().await?;
            all_items.extend(batch);
        }

        Ok(all_items)
    }

    /// Check if iteration has finished
    pub fn is_finished(&self) -> bool {
        self.finished
    }
}

pub trait ObjectOperations {
    type Attributes: Serialize + for<'de> Deserialize<'de>;

    fn collection_name() -> &'static str;

    fn object_url(id: &str) -> String {
        format!("{}/{}", Self::collection_name(), id)
    }

    fn relationships_url(id: &str, relationship: &str) -> String {
        format!(
            "{}/{}/relationships/{}",
            Self::collection_name(),
            id,
            relationship
        )
    }

    fn relationship_objects_url(id: &str, relationship: &str) -> String {
        format!("{}/{}/{}", Self::collection_name(), id, relationship)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_object_serialization() {
        let obj = Object {
            object_type: "file".to_string(),
            id: "abc123".to_string(),
            links: Some(Links {
                self_link: "https://www.virustotal.com/api/v3/files/abc123".to_string(),
                next: None,
                related: None,
            }),
            attributes: json!({"name": "test.exe", "size": 1024}),
            relationships: None,
        };

        let json = serde_json::to_string(&obj).unwrap();
        assert!(json.contains("\"type\":\"file\""));
        assert!(json.contains("\"id\":\"abc123\""));
    }

    #[test]
    fn test_collection_deserialization() {
        let json = r#"{
            "data": [
                {"type": "file", "id": "1"},
                {"type": "file", "id": "2"}
            ],
            "meta": {
                "cursor": "next_cursor"
            }
        }"#;

        let collection: Collection<ObjectDescriptor> = serde_json::from_str(json).unwrap();
        assert_eq!(collection.data.len(), 2);
        assert_eq!(collection.meta.unwrap().cursor.unwrap(), "next_cursor");
    }
}
