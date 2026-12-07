//! Which Midnight network a node is on, identified by its genesis block hash.
//!
//! Every block of a chain descends from its genesis block, so the hash of the
//! block at height 0 distinguishes one network from another.

use std::fmt;

use midnight_decoding::block::Hash;

/// A Midnight network, identified by the hash of its genesis block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    /// Midnight Mainnet.
    Mainnet,
    /// Midnight Preprod testnet.
    Preprod,
    /// Midnight Preview testnet.
    Preview,
    /// Another network (such as a local or private devnet), identified by the
    /// BLAKE2b-256 hash of its genesis block.
    Custom(Hash),
}

/// Genesis hash of Midnight Mainnet (`1941ca8e2bb88146c14dea084d3be7eb6e96ca7135429c543848b628124f2854`).
const MAINNET_GENESIS: Hash = [
    0x19, 0x41, 0xca, 0x8e, 0x2b, 0xb8, 0x81, 0x46, 0xc1, 0x4d, 0xea, 0x08, 0x4d, 0x3b, 0xe7, 0xeb,
    0x6e, 0x96, 0xca, 0x71, 0x35, 0x42, 0x9c, 0x54, 0x38, 0x48, 0xb6, 0x28, 0x12, 0x4f, 0x28, 0x54,
];

/// Genesis hash of Midnight Preprod (`df831b09a8baa92badf47762ce5ac439b7e47e3ed3d39600cfdd44fad552361b`).
const PREPROD_GENESIS: Hash = [
    0xdf, 0x83, 0x1b, 0x09, 0xa8, 0xba, 0xa9, 0x2b, 0xad, 0xf4, 0x77, 0x62, 0xce, 0x5a, 0xc4, 0x39,
    0xb7, 0xe4, 0x7e, 0x3e, 0xd3, 0xd3, 0x96, 0x00, 0xcf, 0xdd, 0x44, 0xfa, 0xd5, 0x52, 0x36, 0x1b,
];

/// Genesis hash of Midnight Preview (`3c096de209e06a1a8c52be7bda109ee8c891a42288c0a9db5495f9616dd13796`).
const PREVIEW_GENESIS: Hash = [
    0x3c, 0x09, 0x6d, 0xe2, 0x09, 0xe0, 0x6a, 0x1a, 0x8c, 0x52, 0xbe, 0x7b, 0xda, 0x10, 0x9e, 0xe8,
    0xc8, 0x91, 0xa4, 0x22, 0x88, 0xc0, 0xa9, 0xdb, 0x54, 0x95, 0xf9, 0x61, 0x6d, 0xd1, 0x37, 0x96,
];

impl Network {
    /// The networks whose genesis block hash is built in.
    pub const KNOWN: [Network; 3] = [Network::Mainnet, Network::Preprod, Network::Preview];

    /// The name used for [`Network::Custom`].
    pub const CUSTOM: &'static str = "custom";

    /// Returns the lowercase network name (`"mainnet"`, `"preprod"`,
    /// `"preview"`, or `"custom"`).
    pub fn name(&self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Preprod => "preprod",
            Network::Preview => "preview",
            Network::Custom(_) => Self::CUSTOM,
        }
    }

    /// Looks up a built-in network by its lowercase name.
    pub fn known(name: &str) -> Option<Network> {
        Self::KNOWN
            .into_iter()
            .find(|network| network.name() == name)
    }

    /// Returns the hash of the network's genesis block.
    pub fn genesis_hash(&self) -> Hash {
        match self {
            Network::Mainnet => MAINNET_GENESIS,
            Network::Preprod => PREPROD_GENESIS,
            Network::Preview => PREVIEW_GENESIS,
            Network::Custom(hash) => *hash,
        }
    }

    /// Checks that a node whose genesis block has `node_genesis` is on this
    /// network.
    pub fn check(&self, node_genesis: &Hash) -> Result<(), WrongNetwork> {
        if *node_genesis == self.genesis_hash() {
            return Ok(());
        }

        Err(WrongNetwork {
            expected: *self,
            node_genesis: *node_genesis,
        })
    }
}

/// Error returned when a node's genesis block does not match the expected
/// [`Network`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrongNetwork {
    /// The network expected by the caller.
    pub expected: Network,
    /// The hash of the node's actual genesis block.
    pub node_genesis: Hash,
}

impl WrongNetwork {
    /// Returns the built-in network the node is on, if its genesis hash
    /// matches one of [`Network::KNOWN`].
    pub fn node_network(&self) -> Option<Network> {
        Network::KNOWN
            .into_iter()
            .find(|network| network.genesis_hash() == self.node_genesis)
    }
}

impl std::error::Error for WrongNetwork {}

impl fmt::Display for WrongNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let node = hex::encode(self.node_genesis);

        match (self.node_network(), self.expected) {
            (Some(network), Network::Custom(hash)) => write!(
                f,
                "the node is on Midnight {network}, not the custom network whose genesis block \
                 is {}",
                hex::encode(hash)
            ),
            (Some(network), expected) => {
                write!(
                    f,
                    "the node is on Midnight {network}, not Midnight {expected}"
                )
            }
            (None, Network::Custom(hash)) => write!(
                f,
                "the node's genesis block is {node}, not {}, the genesis block of the custom \
                 network",
                hex::encode(hash)
            ),
            (None, expected) => write!(
                f,
                "the node's genesis block is {node}, not {}, the genesis block of Midnight \
                 {expected}",
                hex::encode(expected.genesis_hash())
            ),
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use midnight_decoding::block::parse_hash;

    use super::*;

    const MAINNET: &str = "1941ca8e2bb88146c14dea084d3be7eb6e96ca7135429c543848b628124f2854";
    const PREPROD: &str = "df831b09a8baa92badf47762ce5ac439b7e47e3ed3d39600cfdd44fad552361b";
    const PREVIEW: &str = "3c096de209e06a1a8c52be7bda109ee8c891a42288c0a9db5495f9616dd13796";

    fn hash(text: &str) -> Hash {
        parse_hash(text).unwrap()
    }

    #[test]
    fn a_node_on_the_network_expected_passes() {
        assert_eq!(Network::Mainnet.check(&hash(MAINNET)), Ok(()));
        assert_eq!(Network::Preprod.check(&hash(PREPROD)), Ok(()));
        assert_eq!(Network::Preview.check(&hash(PREVIEW)), Ok(()));
    }

    #[test]
    fn a_node_on_another_known_network_is_named_with_the_network_expected() {
        let error = Network::Preprod.check(&hash(PREVIEW)).unwrap_err();

        assert_eq!(
            error.to_string(),
            "the node is on Midnight preview, not Midnight preprod"
        );
    }

    #[test]
    fn a_node_on_an_unknown_network_is_named_by_both_genesis_hashes() {
        let error = Network::Mainnet.check(&[0xab; 32]).unwrap_err();

        assert_eq!(
            error.to_string(),
            format!(
                "the node's genesis block is {}, not {MAINNET}, the genesis block of Midnight \
                 mainnet",
                "ab".repeat(32)
            )
        );
    }

    #[test]
    fn a_custom_network_passes_a_node_with_its_genesis_hash() {
        assert_eq!(Network::Custom([0xab; 32]).check(&[0xab; 32]), Ok(()));
    }

    #[test]
    fn a_node_on_an_unknown_network_against_a_custom_one_names_each_hash_once() {
        let error = Network::Custom([0xab; 32]).check(&[0xcd; 32]).unwrap_err();

        assert_eq!(
            error.to_string(),
            format!(
                "the node's genesis block is {}, not {}, the genesis block of the custom network",
                "cd".repeat(32),
                "ab".repeat(32)
            )
        );
    }

    #[test]
    fn each_built_in_network_is_found_by_its_name() {
        for (name, network) in [
            ("mainnet", Network::Mainnet),
            ("preprod", Network::Preprod),
            ("preview", Network::Preview),
        ] {
            assert_eq!(Network::known(name), Some(network));
            assert_eq!(network.to_string(), name);
        }

        assert_eq!(Network::known("custom"), None);
        assert_eq!(Network::Custom([0xab; 32]).to_string(), "custom");
    }

    #[test]
    fn a_node_on_a_known_network_is_named_against_a_custom_one() {
        let error = Network::Custom([0xab; 32])
            .check(&hash(PREPROD))
            .unwrap_err();

        assert_eq!(
            error.to_string(),
            format!(
                "the node is on Midnight preprod, not the custom network whose genesis block is \
                 {}",
                "ab".repeat(32)
            )
        );
    }
}
