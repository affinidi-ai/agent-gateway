pub mod communication;
pub mod did_manager;
pub mod filesystem;
pub mod handlers;
pub mod q3_resource_config;
pub mod reader;
pub mod reference_fields;
pub mod store;
#[cfg(test)]
pub(crate) mod test_builds;
pub mod transport;
pub mod types;
pub mod worker;

pub use communication::TrustRegistryListenerManager;
pub use filesystem::FileSystemTrustRegistryStore;
pub use store::TrustRegistryStore;
pub use worker::TrustRegistryWorker;

#[cfg(test)]
mod tests {
    use super::types::{TrAdminListRecordsResponse, TrustRegistryListRecordsResponse};

    #[test]
    fn list_records_response_includes_round_trip_time() {
        let response = TrustRegistryListRecordsResponse::from_list_records(
            TrAdminListRecordsResponse {
                count: 0,
                records: Vec::new(),
                next_cursor: None,
                capped: false,
            },
            17,
        );

        let json = serde_json::to_value(response).expect("response should serialize");

        assert_eq!(json["count"], 0);
        assert_eq!(json["records"], serde_json::json!([]));
        assert_eq!(json["round_trip_ms"], 17);
        assert_eq!(json["truncated"], false);
    }

    #[test]
    fn a_listing_that_stopped_before_the_end_is_truncated() {
        let response = TrustRegistryListRecordsResponse::from_list_records(
            TrAdminListRecordsResponse {
                count: 0,
                records: Vec::new(),
                next_cursor: Some("4000".to_string()),
                capped: false,
            },
            17,
        );

        assert!(response.truncated);
    }

    #[test]
    fn a_listing_the_gateway_capped_is_truncated() {
        let response = TrustRegistryListRecordsResponse::from_list_records(
            TrAdminListRecordsResponse {
                count: 0,
                records: Vec::new(),
                next_cursor: None,
                capped: true,
            },
            17,
        );

        assert!(response.truncated);
    }
}
