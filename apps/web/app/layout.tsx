import "./styles.css";
export const metadata = {
  title: "Cloudline",
  description: "Lightweight cloud posture review for AWS, Azure, and GCP inventories."
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
