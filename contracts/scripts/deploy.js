// Deploys NoForgery and writes {address, chainId, abi} for the backend.
const fs = require("fs");
const path = require("path");
const hre = require("hardhat");

async function main() {
  const live = !["hardhat", "localhost"].includes(hre.network.name);
  if (live && !process.env.DEPLOYER_PRIVATE_KEY) {
    throw new Error(`DEPLOYER_PRIVATE_KEY is required to deploy to ${hre.network.name}`);
  }
  if (live && !process.env.NF_METADATA_BASE_URI) {
    throw new Error(`NF_METADATA_BASE_URI is required to deploy to ${hre.network.name}`);
  }
  const out =
    process.env.NF_ABI_OUT ||
    path.join(__dirname, "..", "..", "backend", "app", "abi", "NoForgery.json");

  // Idempotent mode (used by docker compose): keep an existing deployment if its code is live.
  if (process.env.NF_SKIP_IF_DEPLOYED === "1" && fs.existsSync(out)) {
    const existing = JSON.parse(fs.readFileSync(out, "utf8"));
    const { chainId: current } = await hre.ethers.provider.getNetwork();
    const code = await hre.ethers.provider.getCode(existing.address);
    if (Number(current) === existing.chainId && code !== "0x") {
      console.log(`NoForgery already deployed at ${existing.address}; skipping`);
      return;
    }
  }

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
  fs.mkdirSync(path.dirname(out), { recursive: true });
  const deployment = {
    address,
    chainId: Number(chainId),
    network: hre.network.name,
    constructorArgs: [admin, baseURI],
    abi,
  };
  fs.writeFileSync(out, JSON.stringify(deployment, null, 2) + "\n");
  console.log(`NoForgery deployed to ${address} (chain ${chainId}); admin ${admin}; wrote ${out}`);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
