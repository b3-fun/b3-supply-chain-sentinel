import { Package, Columns2, ShieldCheck } from "lucide-react"

export const guide = {
  repo: "b3-supply-chain-sentinel",
  title: "Supply Chain Sentinel",
  summary: "See what changes when you upgrade a dependency.",
  action: "Open the comparison",
  steps: [
    { icon: Package, title: "Pick a package", text: "Start with an example or enter the exact version from your lockfile." },
    { icon: Columns2, title: "Compare releases", text: "See which advisories were added, removed or shared across both versions." },
    { icon: ShieldCheck, title: "Review the upgrade", text: "Read the advisory details and test compatibility in your own project." },
  ],
}
