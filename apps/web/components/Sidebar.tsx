"use client";

const NAV = [
  { id: "analyze", label: "Analyze", icon: "▰" },
  { id: "posture", label: "Posture", icon: "◴" },
  { id: "exposure", label: "Exposure", icon: "◈" },
  { id: "inventory", label: "Inventory", icon: "▤" },
  { id: "findings", label: "Findings", icon: "◎" },
  { id: "assistant", label: "Assistant", icon: "✦" },
];

export function Sidebar({ active }: { active: string }) {
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="logo" aria-hidden>CL</div>
        <div>
          <strong>Cloudline</strong>
          <span>Cloud posture review</span>
        </div>
      </div>
      <nav>
        {NAV.map((item) => (
          <a key={item.id} href={`#${item.id}`} className={active === item.id ? "active" : ""}>
            <span className="nav-icon" aria-hidden>{item.icon}</span>
            {item.label}
          </a>
        ))}
      </nav>
      <div className="sidebar-note">
        <span>Module 08</span>
        <p>Part of the OpsDeck DevSecOps platform. Designed to plug back in as the cloud posture lens.</p>
      </div>
    </aside>
  );
}
