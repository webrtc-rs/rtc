#![no_main]
use libfuzzer_sys::fuzz_target;
use rtc_dtls::crypto_provider::default_provider;
use rtc_dtls::state::State;

fuzz_target!(|data: &[u8]| {
    let provider = default_provider().expect("a built-in crypto provider");
    let mut state = State::new(provider, false);
    let _ = state.unmarshal_binary(data);
});
