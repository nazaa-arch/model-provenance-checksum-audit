import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Model Provenance & Checksum Audit Client",
  description:
    "TRACE-Act-inspired verifier for SHA-256 checksums, SPDX licenses, and model card disclosures prior to production AI deployment.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
