import type { Metadata } from "next";
import "./globals.css";
import Sidebar from "./components/Sidebar";

export const metadata: Metadata = {
  title: "Threat Hunter Portal | Securonix ATS",
  description: "Modern threat hunting knowledge portal for SOC analysts. Browse 5,800+ threat groups with detection queries, IOCs, and MITRE ATT&CK mappings.",
  keywords: "threat hunting, SOC, cybersecurity, IOC, MITRE ATT&CK, detection queries, malware, APT",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet" />
      </head>
      <body className="bg-bg-primary text-text-primary antialiased min-h-screen">
        <div className="flex min-h-screen">
          <Sidebar />
          <main className="flex-1 ml-0 md:ml-64 pb-20 md:pb-0">
            {children}
          </main>
        </div>
      </body>
    </html>
  );
}
