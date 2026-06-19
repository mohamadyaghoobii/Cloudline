export function Shell({ children }: { children: React.ReactNode }) {
  return (
    <main className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="logo">CL</div>
          <div>
            <strong>Cloudline</strong>
            <span>Cloud posture review</span>
          </div>
        </div>
        <nav>
          <a className="active">Overview</a>
          <a>Analyze</a>
          <a>Resources</a>
          <a>Findings</a>
          <a>Rules</a>
          <a>Reports</a>
        </nav>
        <div className="sidebarNote">
          <span>Module 8</span>
          <p>Designed to connect back into OpsDeck as the cloud posture lens.</p>
        </div>
      </aside>
      <section className="content">{children}</section>
    </main>
  );
}
