// Deploys NoForgery and writes {address, chainId, abi} for the backend.
const fs = require("fs");
const path = require("path");
const hre = require("hardhat");

async function main() {
  const [deployer] = await hre.ethers.getSigners();
  if (!deployer) throw new Error("No deployer account configured for this network");
  const admin = process.env.NF_ADMIN_ADDRESS || deployer.address;
  const baseURI = process.env.NF_METADATA_BASE_URI || "http://localhost:8000/api/metadata/";

  const factory = await hre.ethers.getContractFactory("NoForgery");
  const contract = await factory.deploy(admin, baseURI);
  await contract.waitForDeployment();

  const address = await contract.getAddress();
  const { chainId } = await hre.ethers.provider.getNetwork();
  const { abi } = await hre.artifacts.readArtifact("NoForgery");
  const out =
    process.env.NF_ABI_OUT ||
    path.join(__dirname, "..", "..", "backend", "app", "abi", "NoForgery.json");
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify({ address, chainId: Number(chainId), abi }, null, 2) + "\n");
  console.log(`NoForgery deployed to ${address} (chain ${chainId}); admin ${admin}; wrote ${out}`);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
