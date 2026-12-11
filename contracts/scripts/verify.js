// Verifies a deployed NoForgery on Polygonscan using the deployment file written by deploy.js.
//   NF_ABI_OUT=./deployments/amoy.json npx hardhat run scripts/verify.js --network amoy
const fs = require("fs");
const path = require("path");
const hre = require("hardhat");

async function main() {
  if (!process.env.POLYGONSCAN_API_KEY) throw new Error("POLYGONSCAN_API_KEY is required");
  const file =
    process.env.NF_ABI_OUT ||
    path.join(__dirname, "..", "..", "backend", "app", "abi", "NoForgery.json");
  const deployment = JSON.parse(fs.readFileSync(file, "utf8"));
  if (deployment.network !== hre.network.name) {
    throw new Error(`${file} is for ${deployment.network}, not ${hre.network.name}`);
  }
  await hre.run("verify:verify", {
    address: deployment.address,
    constructorArguments: deployment.constructorArgs,
  });
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
