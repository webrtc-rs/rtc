//! Browser interoperability tests. See tests-chrome/README.md.
mod harness;

macro_rules! chrome_test {
    ($case:ident) => {
        #[tokio::test]
        #[ignore = "requires Google Chrome"]
        async fn $case() -> anyhow::Result<()> {
            crate::harness::run(stringify!($case)).await
        }
    };
}

mod chrome_audio_red;
mod chrome_codec_preferences;
mod chrome_data_channels;
mod chrome_data_channels_close_by_browser;
mod chrome_data_channels_close_by_rtc;
mod chrome_data_channels_create;
mod chrome_dtls_versions;
mod chrome_ice_restart_by_browser;
mod chrome_ice_restart_by_rtc;
mod chrome_interceptor_rtcp_reports;
mod chrome_mdns_query_and_gather;
mod chrome_media_rejection;
mod chrome_msid_without_appdata;
mod chrome_packet_loss;
mod chrome_play_from_disk_remote_first;
mod chrome_play_from_disk_vpx;
mod chrome_reflect_browser_to_rtc;
mod chrome_reflect_rtc_to_browser;
mod chrome_remote_offers;
mod chrome_replace_track;
mod chrome_rtcp_processing;
mod chrome_save_to_disk_vpx;
mod chrome_simulcast_browser_to_rtc;
mod chrome_simulcast_rtc_to_browser;
mod chrome_statistics;
mod chrome_transceiver_stop;
mod chrome_trickle_ice;
