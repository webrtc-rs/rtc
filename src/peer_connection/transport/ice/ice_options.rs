//! The ICE options a session description lists (`a=ice-options`, RFC 8839 §5.6).

#[cfg(test)]
mod ice_options_test;

use sdp::description::common::Attribute;
use sdp::description::session::SessionDescription;

/// The SDP attribute that lists ICE options (RFC 8839 §5.6).
const ATTR_KEY_ICE_OPTIONS: &str = "ice-options";
/// The attribute after which media sections list their ICE options.
const ATTR_KEY_ICE_PWD: &str = "ice-pwd";

/// An ICE option this crate acts on. Tokens it does not know are not represented.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum IceOption {
    /// `sped`: DTLS handshake packets may ride in connectivity checks (draft -01 §5).
    Sped,
}

impl IceOption {
    /// The option's token in `a=ice-options`.
    pub(crate) const fn token(self) -> &'static str {
        match self {
            Self::Sped => "sped",
        }
    }

    /// The option `token` names, if this crate knows it.
    pub(crate) fn from_token(token: &str) -> Option<Self> {
        [Self::Sped]
            .into_iter()
            .find(|option| option.token() == token)
    }
}

/// The known ICE options a description lists, at session or media level.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct IceOptions(Vec<IceOption>);

impl IceOptions {
    /// Collects the known options from every `a=ice-options` in `description`.
    pub(crate) fn from_description(description: &SessionDescription) -> Self {
        let session = description
            .attributes
            .iter()
            .filter(|attribute| attribute.key == ATTR_KEY_ICE_OPTIONS);
        let media = description
            .media_descriptions
            .iter()
            .flat_map(|media| media.attributes.iter())
            .filter(|attribute| attribute.key == ATTR_KEY_ICE_OPTIONS);
        let mut options = Self::default();
        for token in session
            .chain(media)
            .filter_map(|attribute| attribute.value.as_deref())
            .flat_map(str::split_whitespace)
        {
            if let Some(option) = IceOption::from_token(token) {
                options.insert(option);
            }
        }
        options
    }

    /// Adds `option`, once.
    pub(crate) fn insert(&mut self, option: IceOption) {
        if !self.contains(option) {
            self.0.push(option);
        }
    }

    /// Whether `option` is listed.
    pub(crate) fn contains(&self, option: IceOption) -> bool {
        self.0.contains(&option)
    }

    /// Lists the options in every media section of `description` that has ICE credentials,
    /// right after `a=ice-pwd`, as libwebrtc and Pion do. Writes nothing for an empty set.
    pub(crate) fn write_to(&self, mut description: SessionDescription) -> SessionDescription {
        if self.0.is_empty() {
            return description;
        }
        let value = self
            .0
            .iter()
            .map(|option| option.token())
            .collect::<Vec<_>>()
            .join(" ");
        for media in &mut description.media_descriptions {
            if let Some(index) = media
                .attributes
                .iter()
                .position(|attribute| attribute.key == ATTR_KEY_ICE_PWD)
            {
                media.attributes.insert(
                    index + 1,
                    Attribute::new(ATTR_KEY_ICE_OPTIONS.to_owned(), Some(value.clone())),
                );
            }
        }
        description
    }
}
