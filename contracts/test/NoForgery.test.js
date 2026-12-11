const { expect } = require("chai");
const { ethers } = require("hardhat");
const { loadFixture, time } = require("@nomicfoundation/hardhat-network-helpers");

const BASE_URI = "http://localhost:8000/api/metadata/";
const h = (s) => ethers.sha256(ethers.toUtf8Bytes(s));
const HASH = h("certificate-1.pdf");
const HASH2 = h("certificate-2.pdf");
const ISSUER_ROLE = ethers.id("ISSUER_ROLE");

async function deployFixture() {
  const [admin, uni, uni2, stranger, holder] = await ethers.getSigners();
  const NoForgery = await ethers.getContractFactory("NoForgery");
  const nf = await NoForgery.deploy(admin.address, BASE_URI);
  await nf.addIssuer(uni.address, "Uni One");
  await nf.addIssuer(uni2.address, "Uni Two");
  return { nf, admin, uni, uni2, stranger, holder };
}

async function issuedFixture() {
  const ctx = await deployFixture();
  await ctx.nf.connect(ctx.uni).issue(HASH);
  return ctx;
}

describe("NoForgery", function () {
  describe("deployment", function () {
    it("grants admin role and sets metadata", async function () {
      const { nf, admin } = await loadFixture(deployFixture);
      expect(await nf.hasRole(await nf.DEFAULT_ADMIN_ROLE(), admin.address)).to.equal(true);
      expect(await nf.ISSUER_ROLE()).to.equal(ISSUER_ROLE);
      expect(await nf.name()).to.equal("noForgery Credential");
      expect(await nf.symbol()).to.equal("NOFC");
    });

    it("rejects a zero admin", async function () {
      const NoForgery = await ethers.getContractFactory("NoForgery");
      await expect(NoForgery.deploy(ethers.ZeroAddress, BASE_URI)).to.be.revertedWithCustomError(
        NoForgery,
        "ZeroAddress",
      );
    });
  });

  describe("issuer management", function () {
    it("adds an issuer with event", async function () {
      const { nf, stranger } = await loadFixture(deployFixture);
      await expect(nf.addIssuer(stranger.address, "Uni Three"))
        .to.emit(nf, "IssuerAdded")
        .withArgs(stranger.address, "Uni Three");
      expect(await nf.hasRole(ISSUER_ROLE, stranger.address)).to.equal(true);
    });

    it("rejects zero address and duplicate issuers", async function () {
      const { nf, uni } = await loadFixture(deployFixture);
      await expect(nf.addIssuer(ethers.ZeroAddress, "x")).to.be.revertedWithCustomError(
        nf,
        "ZeroAddress",
      );
      await expect(nf.addIssuer(uni.address, "again"))
        .to.be.revertedWithCustomError(nf, "AlreadyIssuer")
        .withArgs(uni.address);
    });

    it("removes an issuer with event; removing a non-issuer reverts", async function () {
      const { nf, uni, stranger } = await loadFixture(deployFixture);
      await expect(nf.removeIssuer(uni.address)).to.emit(nf, "IssuerRemoved").withArgs(uni.address);
      await expect(nf.removeIssuer(stranger.address))
        .to.be.revertedWithCustomError(nf, "NotIssuer")
        .withArgs(stranger.address);
    });

    it("restricts admin functions to the admin", async function () {
      const { nf, uni, stranger } = await loadFixture(deployFixture);
      for (const call of [
        nf.connect(stranger).addIssuer(stranger.address, "x"),
        nf.connect(uni).removeIssuer(uni.address),
        nf.connect(stranger).setBaseURI("https://evil/"),
      ]) {
        await expect(call).to.be.revertedWithCustomError(nf, "AccessControlUnauthorizedAccount");
      }
    });
  });

  describe("issue and verify", function () {
    it("issues, emits events and verifies as valid", async function () {
      const { nf, uni } = await loadFixture(deployFixture);
      const tokenId = BigInt(HASH);
      await expect(nf.connect(uni).issue(HASH))
        .to.emit(nf, "CredentialIssued")
        .withArgs(HASH, uni.address, tokenId)
        .and.to.emit(nf, "Locked")
        .withArgs(tokenId)
        .and.to.emit(nf, "Transfer")
        .withArgs(ethers.ZeroAddress, uni.address, tokenId);
      const ts = await time.latest();
      const [exists, valid, revoked, issuer, issuedAt] = await nf.verify(HASH);
      expect([exists, valid, revoked, issuer, issuedAt]).to.deep.equal([
        true,
        true,
        false,
        uni.address,
        BigInt(ts),
      ]);
      expect(await nf.ownerOf(tokenId)).to.equal(uni.address);
      expect(await nf.balanceOf(uni.address)).to.equal(1n);
      const c = await nf.credential(HASH);
      expect(c.issuer).to.equal(uni.address);
      expect(c.issuedAt).to.equal(BigInt(ts));
      expect(c.revokedAt).to.equal(0n);
      expect(c.revoked).to.equal(false);
    });

    it("returns tokenURI as baseURI + 0x hash", async function () {
      const { nf } = await loadFixture(issuedFixture);
      expect(await nf.tokenURI(BigInt(HASH))).to.equal(BASE_URI + HASH);
    });

    it("setBaseURI changes tokenURI and emits", async function () {
      const { nf } = await loadFixture(issuedFixture);
      await expect(nf.setBaseURI("https://nf.example/m/"))
        .to.emit(nf, "BaseURIUpdated")
        .withArgs("https://nf.example/m/");
      expect(await nf.tokenURI(BigInt(HASH))).to.equal("https://nf.example/m/" + HASH);
    });

    it("unknown hash: verify reports not found; credential/tokenURI/locked revert", async function () {
      const { nf } = await loadFixture(issuedFixture);
      const [exists, valid, revoked, issuer, issuedAt] = await nf.verify(HASH2);
      expect([exists, valid, revoked, issuer, issuedAt]).to.deep.equal([
        false,
        false,
        false,
        ethers.ZeroAddress,
        0n,
      ]);
      await expect(nf.credential(HASH2))
        .to.be.revertedWithCustomError(nf, "UnknownCredential")
        .withArgs(HASH2);
      await expect(nf.tokenURI(BigInt(HASH2))).to.be.revertedWithCustomError(
        nf,
        "ERC721NonexistentToken",
      );
      await expect(nf.locked(BigInt(HASH2))).to.be.revertedWithCustomError(
        nf,
        "ERC721NonexistentToken",
      );
    });

    it("rejects non-issuers and zero hash", async function () {
      const { nf, uni, stranger, admin } = await loadFixture(deployFixture);
      await expect(nf.connect(stranger).issue(HASH))
        .to.be.revertedWithCustomError(nf, "AccessControlUnauthorizedAccount")
        .withArgs(stranger.address, ISSUER_ROLE);
      await expect(nf.connect(admin).issue(HASH)).to.be.revertedWithCustomError(
        nf,
        "AccessControlUnauthorizedAccount",
      );
      await expect(nf.connect(uni).issue(ethers.ZeroHash)).to.be.revertedWithCustomError(
        nf,
        "ZeroHash",
      );
    });

    it("rejects duplicates, also from another issuer", async function () {
      const { nf, uni, uni2 } = await loadFixture(issuedFixture);
      for (const signer of [uni, uni2]) {
        await expect(nf.connect(signer).issue(HASH))
          .to.be.revertedWithCustomError(nf, "AlreadyIssued")
          .withArgs(HASH);
      }
    });
  });

  describe("soulbound", function () {
    it("blocks all transfers", async function () {
      const { nf, uni, holder } = await loadFixture(issuedFixture);
      const id = BigInt(HASH);
      await expect(
        nf.connect(uni).transferFrom(uni.address, holder.address, id),
      ).to.be.revertedWithCustomError(nf, "Soulbound");
      await expect(
        nf
          .connect(uni)
          ["safeTransferFrom(address,address,uint256)"](uni.address, holder.address, id),
      ).to.be.revertedWithCustomError(nf, "Soulbound");
      await expect(
        nf
          .connect(uni)
          ["safeTransferFrom(address,address,uint256,bytes)"](
            uni.address,
            holder.address,
            id,
            "0x",
          ),
      ).to.be.revertedWithCustomError(nf, "Soulbound");
      expect(await nf.ownerOf(id)).to.equal(uni.address);
    });

    it("blocks approvals", async function () {
      const { nf, uni, holder } = await loadFixture(issuedFixture);
      await expect(
        nf.connect(uni).approve(holder.address, BigInt(HASH)),
      ).to.be.revertedWithCustomError(nf, "Soulbound");
      await expect(
        nf.connect(uni).setApprovalForAll(holder.address, true),
      ).to.be.revertedWithCustomError(nf, "Soulbound");
      expect(await nf.getApproved(BigInt(HASH))).to.equal(ethers.ZeroAddress);
      expect(await nf.isApprovedForAll(uni.address, holder.address)).to.equal(false);
    });

    it("reports locked and supports ERC-5192, ERC-721, AccessControl, ERC-165", async function () {
      const { nf } = await loadFixture(issuedFixture);
      expect(await nf.locked(BigInt(HASH))).to.equal(true);
      for (const id of ["0xb45a3c0e", "0x80ac58cd", "0x5b5e139f", "0x7965db0b", "0x01ffc9a7"]) {
        expect(await nf.supportsInterface(id), id).to.equal(true);
      }
      expect(await nf.supportsInterface("0xffffffff")).to.equal(false);
    });
  });

  describe("revocation", function () {
    it("original issuer revokes; verify reports revoked", async function () {
      const { nf, uni } = await loadFixture(issuedFixture);
      await expect(nf.connect(uni).revoke(HASH))
        .to.emit(nf, "CredentialRevoked")
        .withArgs(HASH, uni.address);
      const ts = await time.latest();
      const [exists, valid, revoked] = await nf.verify(HASH);
      expect([exists, valid, revoked]).to.deep.equal([true, false, true]);
      const c = await nf.credential(HASH);
      expect(c.revokedAt).to.equal(BigInt(ts));
    });

    it("rejects a double revoke", async function () {
      const { nf, uni } = await loadFixture(issuedFixture);
      await nf.connect(uni).revoke(HASH);
      await expect(nf.connect(uni).revoke(HASH))
        .to.be.revertedWithCustomError(nf, "AlreadyRevoked")
        .withArgs(HASH);
    });

    it("rejects another issuer, a stranger and the admin", async function () {
      const { nf, uni2, stranger, admin } = await loadFixture(issuedFixture);
      await expect(nf.connect(uni2).revoke(HASH)).to.be.revertedWithCustomError(
        nf,
        "NotOriginalIssuer",
      );
      for (const signer of [stranger, admin]) {
        await expect(nf.connect(signer).revoke(HASH)).to.be.revertedWithCustomError(
          nf,
          "AccessControlUnauthorizedAccount",
        );
      }
    });

    it("rejects revoking an unknown hash", async function () {
      const { nf, uni } = await loadFixture(issuedFixture);
      await expect(nf.connect(uni).revoke(HASH2))
        .to.be.revertedWithCustomError(nf, "UnknownCredential")
        .withArgs(HASH2);
    });

    it("a removed issuer can no longer revoke or issue", async function () {
      const { nf, uni } = await loadFixture(issuedFixture);
      await nf.removeIssuer(uni.address);
      await expect(nf.connect(uni).revoke(HASH)).to.be.revertedWithCustomError(
        nf,
        "AccessControlUnauthorizedAccount",
      );
      await expect(nf.connect(uni).issue(HASH2)).to.be.revertedWithCustomError(
        nf,
        "AccessControlUnauthorizedAccount",
      );
    });
  });

  describe("issuer removal", function () {
    it("invalidates credentials without marking them revoked; re-adding restores", async function () {
      const { nf, uni } = await loadFixture(issuedFixture);
      await nf.removeIssuer(uni.address);
      let [exists, valid, revoked, issuer] = await nf.verify(HASH);
      expect([exists, valid, revoked, issuer]).to.deep.equal([true, false, false, uni.address]);
      await nf.addIssuer(uni.address, "Uni One");
      [exists, valid, revoked] = await nf.verify(HASH);
      expect([exists, valid, revoked]).to.deep.equal([true, true, false]);
    });

    it("does not affect other issuers' credentials", async function () {
      const { nf, uni, uni2 } = await loadFixture(issuedFixture);
      await nf.connect(uni2).issue(HASH2);
      await nf.removeIssuer(uni.address);
      const [, valid] = await nf.verify(HASH2);
      expect(valid).to.equal(true);
    });
  });
});
