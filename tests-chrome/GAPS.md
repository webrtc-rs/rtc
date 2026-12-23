# Browser coverage gaps

Local tracking records for the rtc maintainers. Review by 2027-03-21. Update the manifest when retiring a gap or documenting a new review.

## hevc

Positive H.265 playback and recording need a Chrome host with hardware support. Portable runs check refusal when unavailable.

## passive-tcp

Chrome cannot act as the passive ICE-TCP peer. The active offer has native evidence only.

## offer-file

Offer-first data-channels-create reads the answer file before Chrome can produce it. Stdin is covered.

## simulcast

Chrome cannot demonstrate three simultaneous return encodings on one receiver. Only the selected layer is decoded.

## stats

Stats tests check timestamp units and the local priority, but not the remote priority formula.

## nomination

Relay-only checks verify relay traffic but cannot guarantee nomination of that path.
