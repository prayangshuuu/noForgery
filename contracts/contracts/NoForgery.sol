// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";

/// @title ERC-5192 minimal soulbound interface
/// @author noForgery
/// @notice Signals that tokens are permanently non-transferable
interface IERC5192 {
    /// @notice Emitted when a token is locked (never transferable)
    /// @param tokenId Locked token
    event Locked(uint256 tokenId);

    /// @notice Emitted when a token is unlocked (never emitted by NoForgery)
    /// @param tokenId Unlocked token
    event Unlocked(uint256 tokenId);

    /// @notice Whether the token is locked
    /// @param tokenId Token to query
    /// @return True if the token cannot be transferred
    function locked(uint256 tokenId) external view returns (bool);
}

/// @title noForgery credential registry
/// @author noForgery
/// @notice Anchors SHA-256 hashes of academic certificates as soulbound ERC-721 tokens.
///         `tokenId = uint256(hash)`. No personal data is stored on-chain.
/// @dev Not upgradeable by design (see docs/PLAN.md D4).
contract NoForgery is ERC721, AccessControl, IERC5192 {
    /// @notice Role held by registered institutions
    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");

    /// @notice On-chain record of a credential; packed into one storage slot
    struct Credential {
        address issuer;
        uint40 issuedAt;
        uint40 revokedAt;
        bool revoked;
    }

    mapping(bytes32 hash => Credential) private _credentials;
    string private _baseTokenURI;

    /// @notice An issuer was registered
    /// @param issuer Issuer wallet
    /// @param name Institution name
    event IssuerAdded(address indexed issuer, string name);
    /// @notice An issuer was removed
    /// @param issuer Issuer wallet
    event IssuerRemoved(address indexed issuer);
    /// @notice A credential hash was anchored
    /// @param hash Certificate SHA-256
    /// @param issuer Issuer wallet
    /// @param tokenId uint256(hash)
    event CredentialIssued(bytes32 indexed hash, address indexed issuer, uint256 tokenId);
    /// @notice A credential was revoked by its issuer
    /// @param hash Certificate SHA-256
    /// @param issuer Issuer wallet
    event CredentialRevoked(bytes32 indexed hash, address indexed issuer);
    /// @notice The tokenURI prefix changed
    /// @param uri New base URI
    event BaseURIUpdated(string uri);

    error ZeroAddress();
    error ZeroHash();
    error AlreadyIssuer(address issuer);
    error NotIssuer(address issuer);
    error AlreadyIssued(bytes32 hash);
    error UnknownCredential(bytes32 hash);
    error NotOriginalIssuer();
    error AlreadyRevoked(bytes32 hash);
    error Soulbound();

    /// @notice Deploy the registry
    /// @param admin Address granted DEFAULT_ADMIN_ROLE
    /// @param baseURI_ Prefix for tokenURI, e.g. https://host/api/metadata/
    constructor(address admin, string memory baseURI_) ERC721("noForgery Credential", "NOFC") {
        if (admin == address(0)) revert ZeroAddress();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _baseTokenURI = baseURI_;
    }

    // ---------------------------------------------------------------- admin

    /// @notice Register an institution wallet as an issuer
    /// @param issuer Issuer wallet address
    /// @param name Human-readable institution name (emitted only)
    function addIssuer(address issuer, string calldata name) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (issuer == address(0)) revert ZeroAddress();
        if (!_grantRole(ISSUER_ROLE, issuer)) revert AlreadyIssuer(issuer);
        emit IssuerAdded(issuer, name);
    }

    /// @notice Remove an issuer; all of its credentials stop verifying as valid
    /// @param issuer Issuer wallet address
    function removeIssuer(address issuer) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (!_revokeRole(ISSUER_ROLE, issuer)) revert NotIssuer(issuer);
        emit IssuerRemoved(issuer);
    }

    /// @notice Update the tokenURI prefix
    /// @param uri New base URI
    function setBaseURI(string calldata uri) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _baseTokenURI = uri;
        emit BaseURIUpdated(uri);
    }

    // ---------------------------------------------------------- credentials

    /// @notice Anchor a certificate hash; mints a soulbound token to the issuer
    /// @param hash SHA-256 of the exact certificate PDF bytes
    /// @return tokenId uint256(hash)
    function issue(bytes32 hash) external onlyRole(ISSUER_ROLE) returns (uint256 tokenId) {
        if (hash == bytes32(0)) revert ZeroHash();
        tokenId = uint256(hash);
        if (_ownerOf(tokenId) != address(0)) revert AlreadyIssued(hash);
        _credentials[hash] = Credential({
            issuer: msg.sender,
            issuedAt: uint40(block.timestamp),
            revokedAt: 0,
            revoked: false
        });
        _mint(msg.sender, tokenId);
        emit Locked(tokenId);
        emit CredentialIssued(hash, msg.sender, tokenId);
    }

    /// @notice Revoke a credential; only its original issuer, while still an issuer
    /// @param hash Credential hash
    function revoke(bytes32 hash) external onlyRole(ISSUER_ROLE) {
        Credential storage c = _credentials[hash];
        if (c.issuer == address(0)) revert UnknownCredential(hash);
        if (c.issuer != msg.sender) revert NotOriginalIssuer();
        if (c.revoked) revert AlreadyRevoked(hash);
        c.revoked = true;
        c.revokedAt = uint40(block.timestamp);
        emit CredentialRevoked(hash, msg.sender);
    }

    // ---------------------------------------------------------------- views

    /// @notice Verify a hash
    /// @param hash Certificate SHA-256
    /// @return exists Whether the hash was ever issued
    /// @return valid exists && !revoked && issuer still holds ISSUER_ROLE
    /// @return revoked Whether the issuer revoked it
    /// @return issuer Original issuer (zero if unknown)
    /// @return issuedAt Issue timestamp (zero if unknown)
    function verify(
        bytes32 hash
    )
        external
        view
        returns (bool exists, bool valid, bool revoked, address issuer, uint40 issuedAt)
    {
        Credential memory c = _credentials[hash];
        exists = c.issuer != address(0);
        valid = exists && !c.revoked && hasRole(ISSUER_ROLE, c.issuer);
        return (exists, valid, c.revoked, c.issuer, c.issuedAt);
    }

    /// @notice Raw credential record; reverts if unknown
    /// @param hash Credential hash
    function credential(bytes32 hash) external view returns (Credential memory) {
        Credential memory c = _credentials[hash];
        if (c.issuer == address(0)) revert UnknownCredential(hash);
        return c;
    }

    /// @notice Metadata URI: baseURI + 0x-prefixed 32-byte hex hash
    /// @param tokenId Token id (= uint256(hash))
    function tokenURI(uint256 tokenId) public view override returns (string memory) {
        _requireOwned(tokenId);
        return string.concat(_baseTokenURI, Strings.toHexString(tokenId, 32));
    }

    /// @inheritdoc IERC5192
    function locked(uint256 tokenId) external view returns (bool) {
        _requireOwned(tokenId);
        return true;
    }

    /// @inheritdoc ERC721
    function supportsInterface(
        bytes4 interfaceId
    ) public view override(ERC721, AccessControl) returns (bool) {
        return interfaceId == type(IERC5192).interfaceId || super.supportsInterface(interfaceId);
    }

    // ----------------------------------------------------------- soulbound

    /// @notice Disabled: credentials are soulbound
    function approve(address, uint256) public pure override {
        revert Soulbound();
    }

    /// @notice Disabled: credentials are soulbound
    function setApprovalForAll(address, bool) public pure override {
        revert Soulbound();
    }

    /// @dev Allow mint only; block every transfer between non-zero addresses.
    function _update(
        address to,
        uint256 tokenId,
        address auth
    ) internal override returns (address) {
        address from = _ownerOf(tokenId);
        if (from != address(0) && to != address(0)) revert Soulbound();
        return super._update(to, tokenId, auth);
    }
}
