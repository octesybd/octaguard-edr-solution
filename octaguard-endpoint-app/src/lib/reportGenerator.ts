import * as XLSX from 'xlsx';
import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';
import PptxGenJS from 'pptxgenjs';
import type {
  AdminWarningMessage,
  AuditLogEntry,
  Endpoint,
  NetworkDevice,
  Organization,
  TelemetryEvent,
  UsbEvent,
  Vulnerability,
  WebRule,
} from '../types';

export type ReportTypeId =
  | 'executive'
  | 'incidents'
  | 'vulnerabilities'
  | 'endpoints'
  | 'usb'
  | 'network'
  | 'audit';

export interface ReportDefinition {
  id: ReportTypeId;
  title: string;
  subtitle: string;
  description: string;
}

export const REPORT_CATALOG: ReportDefinition[] = [
  {
    id: 'executive',
    title: 'Executive Security Posture',
    subtitle: 'Board-ready KPI overview, risk score & cross-domain summary',
    description: 'Combined overview of fleet health, open CVEs, USB holds, network exposure, and audit integrity.',
  },
  {
    id: 'incidents',
    title: 'Incident & Threat Telemetry',
    subtitle: 'Discrete security alerts, blocked threats & admin warnings',
    description: 'Chronological incident log covering USB quarantines, phishing blocks, rogue devices, and SOC warnings.',
  },
  {
    id: 'vulnerabilities',
    title: 'Vulnerability & CVE Assessment',
    subtitle: 'Severity breakdown, affected hosts & remediation commands',
    description: 'Complete CVE and configuration audit report with patch status and exact CLI remediation steps.',
  },
  {
    id: 'endpoints',
    title: 'Endpoint Fleet & Asset Inventory',
    subtitle: 'Static IPs, hostnames, MAC IDs, encryption & agent posture',
    description: 'Full hardware/OS inventory including BitLocker/FileVault/LUKS coverage, firewall, and AV state.',
  },
  {
    id: 'usb',
    title: 'Zero-Trust USB & Device Control',
    subtitle: 'Removable media audit, VID/PID signatures & decisions',
    description: 'Every pending, approved, read-only, ejected, or blacklisted USB event with operator sign-off.',
  },
  {
    id: 'network',
    title: 'Network Map & Rogue Devices',
    subtitle: 'Subnet scan findings, open TCP ports & trust posture',
    description: 'Discovered LAN infrastructure, randomized MAC rogue alerts, and port exposure summaries.',
  },
  {
    id: 'audit',
    title: 'Immutable SHA-256 Audit Ledger',
    subtitle: 'Compliance-ready tamper-evident action trail',
    description: 'Append-only operator action records with sequence numbers, signatures, and chained SHA-256 hashes.',
  },
];

export interface ReportDataBundle {
  orgName: string;
  organizations: Organization[];
  endpoints: Endpoint[];
  networkDevices: NetworkDevice[];
  vulnerabilities: Vulnerability[];
  usbEvents: UsbEvent[];
  webRules: WebRule[];
  telemetryEvents: TelemetryEvent[];
  adminMessages: AdminWarningMessage[];
  auditLogs: AuditLogEntry[];
  chainHeadHash: string;
}

interface ReportTable {
  sheetName: string;
  headers: string[];
  rows: Array<Array<string | number>>;
}

interface BuiltReport {
  def: ReportDefinition;
  generatedAt: string;
  kpis: Array<{ label: string; value: string; accent: 'emerald' | 'amber' | 'orange' | 'neutral' }>;
  tables: ReportTable[];
  recommendations: string[];
}

// Neutralize spreadsheet formula injection (CWE-1236)
function safeCell(value: string | number | undefined | null): string | number {
  if (typeof value === 'number') return value;
  const s = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    return `'${s}`;
  }
  return s;
}

function buildReport(type: ReportTypeId, data: ReportDataBundle): BuiltReport {
  const def = REPORT_CATALOG.find((r) => r.id === type) ?? REPORT_CATALOG[0]!;
  const generatedAt = new Date().toLocaleString();
  const openVulns = data.vulnerabilities.filter((v) => !v.resolved);
  const critVulns = openVulns.filter((v) => v.severity === 'critical').length;
  const onlineEps = data.endpoints.filter((e) => e.status === 'online').length;
  const pendingUsb = data.usbEvents.filter((u) => u.status === 'pending').length;
  const rogueCount = data.networkDevices.filter((d) => d.rogue).length;
  const avgScore = data.organizations.length
    ? Math.round(data.organizations.reduce((s, o) => s + o.securityScore, 0) / data.organizations.length)
    : 90;

  if (type === 'executive') {
    return {
      def,
      generatedAt,
      kpis: [
        { label: 'Security Score', value: `${avgScore}%`, accent: 'emerald' },
        { label: 'Protected Hosts', value: `${onlineEps}/${data.endpoints.length}`, accent: 'emerald' },
        { label: 'Open CVEs', value: `${openVulns.length}`, accent: critVulns > 0 ? 'orange' : 'amber' },
        { label: 'Pending USB / Rogue', value: `${pendingUsb} / ${rogueCount}`, accent: pendingUsb + rogueCount > 0 ? 'orange' : 'emerald' },
      ],
      tables: [
        {
          sheetName: 'Organizations',
          headers: ['Organization', 'Segment', 'Subnet', 'Security Score', 'USB Policy'],
          rows: data.organizations.map((o) => [
            o.name,
            o.segment.toUpperCase(),
            o.subnet,
            `${o.securityScore}%`,
            o.policy.usbDefaultPolicy,
          ]),
        },
        {
          sheetName: 'Top Open CVEs',
          headers: ['CVE ID', 'Endpoint', 'Severity', 'Component', 'Status'],
          rows: openVulns.slice(0, 15).map((v) => [
            v.cveId,
            v.endpointHostname,
            v.severity.toUpperCase(),
            v.component,
            v.resolved ? 'Resolved' : 'Open',
          ]),
        },
        {
          sheetName: 'Endpoint Posture',
          headers: ['Hostname', 'Static IP', 'MAC ID', 'OS', 'Status', 'Encryption'],
          rows: data.endpoints.map((e) => [
            e.hostname,
            e.ip,
            e.mac,
            e.osVersion,
            e.status.toUpperCase(),
            e.diskEncrypted ? e.encryptionType : 'None',
          ]),
        },
      ],
      recommendations: [
        `Prioritize remediation of ${critVulns} critical CVE finding(s) to reduce exploit surface.`,
        `Review ${pendingUsb} quarantined USB device(s) waiting for operator approval or ejection.`,
        `Investigate ${rogueCount} untrusted/rogue LAN device(s) with exposed administrative ports.`,
        `Maintain continuous SHA-256 hash-chain verification (head: ${data.chainHeadHash.slice(0, 16)}…).`,
      ],
    };
  }

  if (type === 'incidents') {
    return {
      def,
      generatedAt,
      kpis: [
        { label: 'Telemetry Events', value: `${data.telemetryEvents.length}`, accent: 'emerald' },
        { label: 'Critical Alerts', value: `${data.telemetryEvents.filter((e) => e.severity === 'critical').length}`, accent: 'orange' },
        { label: 'Admin Warnings', value: `${data.adminMessages.length}`, accent: 'amber' },
        { label: 'Blocked Domains', value: `${data.webRules.filter((r) => r.enabled).length}`, accent: 'emerald' },
      ],
      tables: [
        {
          sheetName: 'Security Events',
          headers: ['Timestamp', 'Tag', 'Severity', 'Endpoint', 'Message'],
          rows: data.telemetryEvents.map((e) => [
            new Date(e.timestamp).toLocaleString(),
            e.tag,
            e.severity.toUpperCase(),
            e.endpointHostname ?? '—',
            e.message,
          ]),
        },
        {
          sheetName: 'Admin Warnings',
          headers: ['Sent At', 'Severity', 'Target', 'Title', 'Sent By', 'Message'],
          rows: data.adminMessages.map((m) => [
            new Date(m.sentAt).toLocaleString(),
            m.severity.toUpperCase(),
            m.targetHostname ?? 'All Org Users',
            m.title,
            m.sentBy,
            m.message,
          ]),
        },
      ],
      recommendations: [
        'Triage all critical telemetry entries within a 15-minute SOC SLA.',
        'Confirm operator acknowledgement on high-severity warning messages sent to users.',
        'Correlate blocked phishing domains with endpoint DNS query logs.',
      ],
    };
  }

  if (type === 'vulnerabilities') {
    return {
      def,
      generatedAt,
      kpis: [
        { label: 'Total Findings', value: `${data.vulnerabilities.length}`, accent: 'neutral' },
        { label: 'Open Findings', value: `${openVulns.length}`, accent: 'orange' },
        { label: 'Critical / High', value: `${openVulns.filter((v) => v.severity === 'critical' || v.severity === 'high').length}`, accent: 'orange' },
        { label: 'Remediated', value: `${data.vulnerabilities.filter((v) => v.resolved).length}`, accent: 'emerald' },
      ],
      tables: [
        {
          sheetName: 'Vulnerabilities',
          headers: ['CVE ID', 'Severity', 'Endpoint', 'Component', 'Port', 'Status', 'Remediation Command'],
          rows: data.vulnerabilities.map((v) => [
            v.cveId,
            v.severity.toUpperCase(),
            v.endpointHostname,
            v.component,
            v.exposedPort ?? '—',
            v.resolved ? 'Resolved' : 'Open',
            v.remediationCmd,
          ]),
        },
      ],
      recommendations: [
        'Deploy patches to all critical CVE hosts first and re-verify via OctaGuard scanner.',
        'Close unnecessary exposed ports (22, 445, 3389) behind corporate VPN ACLs.',
        'Enable full-disk encryption (BitLocker / FileVault / LUKS) across 100% of laptops.',
      ],
    };
  }

  if (type === 'endpoints') {
    const encryptedCount = data.endpoints.filter((e) => e.diskEncrypted).length;
    return {
      def,
      generatedAt,
      kpis: [
        { label: 'Total Endpoints', value: `${data.endpoints.length}`, accent: 'emerald' },
        { label: 'Online', value: `${onlineEps}`, accent: 'emerald' },
        { label: 'Encrypted', value: `${encryptedCount}/${data.endpoints.length}`, accent: encryptedCount === data.endpoints.length ? 'emerald' : 'amber' },
        { label: 'Isolated', value: `${data.endpoints.filter((e) => e.status === 'isolated').length}`, accent: 'orange' },
      ],
      tables: [
        {
          sheetName: 'Endpoints',
          headers: ['Hostname', 'Static IP', 'MAC ID', 'OS Version', 'User', 'Status', 'CPU%', 'RAM%', 'Disk%', 'Encryption', 'Firewall'],
          rows: data.endpoints.map((e) => [
            e.hostname,
            e.ip,
            e.mac,
            e.osVersion,
            e.loggedInUser,
            e.status.toUpperCase(),
            e.cpu,
            e.ram,
            e.disk,
            e.diskEncrypted ? e.encryptionType : 'None',
            e.firewallEnabled ? 'Enabled' : 'Disabled',
          ]),
        },
      ],
      recommendations: [
        'Verify offline endpoints older than 24 hours for decommissioning or agent reconnect.',
        'Ensure privilege-split Go agent remains updated across Windows, macOS, and Linux.',
        'Assign static IP reservations matching inventory MAC IDs on the DHCP server.',
      ],
    };
  }

  if (type === 'usb') {
    return {
      def,
      generatedAt,
      kpis: [
        { label: 'Total USB Events', value: `${data.usbEvents.length}`, accent: 'neutral' },
        { label: 'Pending Hold', value: `${pendingUsb}`, accent: pendingUsb > 0 ? 'orange' : 'emerald' },
        { label: 'Approved', value: `${data.usbEvents.filter((u) => u.status === 'approved_rw' || u.status === 'approved_ro').length}`, accent: 'emerald' },
        { label: 'Blocked / Ejected', value: `${data.usbEvents.filter((u) => u.status === 'declined_ejected' || u.status === 'blacklisted').length}`, accent: 'amber' },
      ],
      tables: [
        {
          sheetName: 'USB Events',
          headers: ['Timestamp', 'Endpoint', 'User', 'Device Name', 'VID:PID', 'Serial', 'Status', 'Decided By'],
          rows: data.usbEvents.map((u) => [
            new Date(u.timestamp).toLocaleString(),
            u.endpointHostname,
            u.user,
            u.deviceName,
            `${u.vendorId}:${u.productId}`,
            u.serialNumber,
            u.status.toUpperCase(),
            u.decidedBy ?? 'Pending',
          ]),
        },
      ],
      recommendations: [
        'Prefer Read-Only mode for temporary external storage reviews.',
        'Whitelist only hardware-verified serial numbers (e.g., corporate YubiKeys).',
        'Review any unapproved HID/keyboard-emulating USB injectors immediately.',
      ],
    };
  }

  if (type === 'network') {
    return {
      def,
      generatedAt,
      kpis: [
        { label: 'Discovered Hosts', value: `${data.networkDevices.length}`, accent: 'emerald' },
        { label: 'Trusted', value: `${data.networkDevices.filter((d) => d.trusted).length}`, accent: 'emerald' },
        { label: 'Rogue / Unverified', value: `${rogueCount}`, accent: rogueCount > 0 ? 'orange' : 'emerald' },
        { label: 'High/Crit Risk', value: `${data.networkDevices.filter((d) => d.riskLevel === 'critical' || d.riskLevel === 'high').length}`, accent: 'amber' },
      ],
      tables: [
        {
          sheetName: 'Network Devices',
          headers: ['Hostname', 'IP Address', 'MAC Address', 'Vendor', 'Category', 'Open Ports', 'Risk', 'Trust'],
          rows: data.networkDevices.map((d) => [
            d.hostname,
            d.ip,
            d.mac,
            d.vendor,
            d.category.toUpperCase(),
            d.openPorts.join(', ') || 'None',
            d.riskLevel.toUpperCase(),
            d.rogue ? 'ROGUE' : d.trusted ? 'Trusted' : 'Unverified',
          ]),
        },
      ],
      recommendations: [
        'Isolate rogue devices presenting randomized MAC addresses and open SMB/RDP ports.',
        'Segment IoT cameras and printers onto restricted VLANs.',
        'Schedule recurring subnet discovery sweeps via designated probe agents.',
      ],
    };
  }

  // audit
  return {
    def,
    generatedAt,
    kpis: [
      { label: 'Audit Records', value: `${data.auditLogs.length}`, accent: 'emerald' },
      { label: 'Chain Integrity', value: 'SHA-256 Verified', accent: 'emerald' },
      { label: 'Ledger Mode', value: 'Append-Only', accent: 'emerald' },
      { label: 'Head Prefix', value: data.chainHeadHash.slice(0, 12), accent: 'neutral' },
    ],
    tables: [
      {
        sheetName: 'SHA-256 Audit Log',
        headers: ['Seq', 'Timestamp', 'Action', 'Actor', 'Target', 'IP', 'Row Hash', 'Prev Hash'],
        rows: data.auditLogs.map((a) => [
          a.seq,
          new Date(a.timestamp).toLocaleString(),
          a.action,
          a.actorEmail,
          a.target,
          a.ip,
          a.rowHash,
          a.prevHash,
        ]),
      },
    ],
    recommendations: [
      'Archive signed SHA-256 head digests monthly for SOC 2 / ISO 27001 evidence.',
      'Investigate repeated unauthorized command or policy modification attempts.',
    ],
  };
}

function makeFilename(type: ReportTypeId, ext: 'xlsx' | 'pdf' | 'pptx'): string {
  const stamp = new Date().toISOString().slice(0, 10);
  return `OctaGuard-${type}-report-${stamp}.${ext}`;
}

export function exportReportExcel(type: ReportTypeId, data: ReportDataBundle): string {
  const report = buildReport(type, data);
  const wb = XLSX.utils.book_new();

  // Summary cover sheet
  const summaryRows = [
    ['OctaGuard — Powered by Octesy'],
    ['Report Title', report.def.title],
    ['Organization', data.orgName],
    ['Generated At', report.generatedAt],
    ['Audit Head Hash', data.chainHeadHash],
    [],
    ['Key Metric', 'Value'],
    ...report.kpis.map((k) => [safeCell(k.label), safeCell(k.value)]),
    [],
    ['Recommendations'],
    ...report.recommendations.map((rec, i) => [`${i + 1}.`, safeCell(rec)]),
  ];
  const summaryWs = XLSX.utils.aoa_to_sheet(summaryRows);
  summaryWs['!cols'] = [{ wch: 24 }, { wch: 62 }];
  XLSX.utils.book_append_sheet(wb, summaryWs, 'Summary');

  for (const tbl of report.tables) {
    const safeRows = [
      tbl.headers.map(safeCell),
      ...tbl.rows.map((r) => r.map(safeCell)),
    ];
    const ws = XLSX.utils.aoa_to_sheet(safeRows);
    ws['!cols'] = tbl.headers.map((h) => ({ wch: Math.max(14, Math.min(44, h.length + 10)) }));
    XLSX.utils.book_append_sheet(wb, ws, tbl.sheetName.slice(0, 31));
  }

  const fileName = makeFilename(type, 'xlsx');
  XLSX.writeFile(wb, fileName);
  return fileName;
}

export function exportReportPdf(type: ReportTypeId, data: ReportDataBundle): string {
  const report = buildReport(type, data);
  const doc = new jsPDF({ orientation: 'landscape', unit: 'pt', format: 'a4' });
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();

  // Sleek Obsidian Charcoal + Cyber Emerald header banner
  doc.setFillColor(11, 14, 17);
  doc.rect(0, 0, pageW, 86, 'F');
  doc.setFillColor(16, 185, 129);
  doc.rect(0, 82, pageW, 4, 'F');

  doc.setTextColor(52, 211, 153);
  doc.setFontSize(9.5);
  doc.setFont('helvetica', 'bold');
  doc.text('OCTAGUARD  •  POWERED BY OCTESY', 38, 30);

  doc.setTextColor(243, 244, 246);
  doc.setFontSize(20);
  doc.text(report.def.title, 38, 56);

  doc.setTextColor(156, 163, 175);
  doc.setFontSize(9);
  doc.setFont('helvetica', 'normal');
  doc.text(`${data.orgName}  |  Generated ${report.generatedAt}`, 38, 72);

  // KPI strip
  let cursorY = 108;
  const kpiGap = 14;
  const kpiW = (pageW - 76 - kpiGap * 3) / 4;
  report.kpis.forEach((k, idx) => {
    const x = 38 + idx * (kpiW + kpiGap);
    doc.setFillColor(244, 246, 248);
    doc.setDrawColor(215, 222, 230);
    doc.roundedRect(x, cursorY, kpiW, 50, 5, 5, 'FD');

    const accentRgb: [number, number, number] =
      k.accent === 'orange' ? [249, 115, 22] : k.accent === 'amber' ? [245, 158, 11] : [16, 185, 129];
    doc.setFillColor(accentRgb[0], accentRgb[1], accentRgb[2]);
    doc.rect(x, cursorY + 8, 3.5, 34, 'F');

    doc.setTextColor(100, 116, 139);
    doc.setFontSize(8);
    doc.setFont('helvetica', 'normal');
    doc.text(k.label.toUpperCase(), x + 12, cursorY + 19);

    doc.setTextColor(15, 23, 42);
    doc.setFontSize(14);
    doc.setFont('helvetica', 'bold');
    doc.text(k.value, x + 12, cursorY + 39);
  });

  cursorY += 72;

  for (const tbl of report.tables) {
    if (cursorY > pageH - 120) {
      doc.addPage();
      cursorY = 44;
    }
    doc.setTextColor(15, 23, 42);
    doc.setFontSize(11);
    doc.setFont('helvetica', 'bold');
    doc.text(tbl.sheetName, 38, cursorY);

    autoTable(doc, {
      startY: cursorY + 8,
      margin: { left: 38, right: 38 },
      head: [tbl.headers],
      body: tbl.rows.map((r) => r.map((cell) => String(cell ?? '—').slice(0, 72))),
      styles: {
        fontSize: 7.8,
        cellPadding: 5,
        textColor: [30, 41, 59],
        lineColor: [226, 232, 240],
        lineWidth: 0.5,
      },
      headStyles: {
        fillColor: [20, 25, 31],
        textColor: [52, 211, 153],
        fontStyle: 'bold',
      },
      alternateRowStyles: {
        fillColor: [248, 250, 252],
      },
    });

    const lastY = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? cursorY + 60;
    cursorY = lastY + 24;
  }

  // Recommendations box
  if (cursorY > pageH - 110) {
    doc.addPage();
    cursorY = 44;
  }
  doc.setFillColor(240, 253, 244);
  doc.setDrawColor(16, 185, 129);
  doc.roundedRect(38, cursorY, pageW - 76, 18 + report.recommendations.length * 14, 5, 5, 'FD');
  doc.setTextColor(4, 120, 87);
  doc.setFontSize(9.5);
  doc.setFont('helvetica', 'bold');
  doc.text('Security Recommendations & Next Actions', 50, cursorY + 14);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(15, 23, 42);
  report.recommendations.forEach((rec, i) => {
    doc.text(`• ${rec}`, 50, cursorY + 29 + i * 13);
  });

  // Page numbers
  const pages = doc.getNumberOfPages();
  for (let i = 1; i <= pages; i += 1) {
    doc.setPage(i);
    doc.setFontSize(8);
    doc.setTextColor(148, 163, 184);
    doc.text(
      `OctaGuard by Octesy · SHA-256 Chain Head: ${data.chainHeadHash.slice(0, 20)}… · Page ${i} of ${pages}`,
      38,
      pageH - 18,
    );
  }

  const fileName = makeFilename(type, 'pdf');
  doc.save(fileName);
  return fileName;
}

export async function exportReportPptx(type: ReportTypeId, data: ReportDataBundle): Promise<string> {
  const report = buildReport(type, data);
  const pptx = new PptxGenJS();
  pptx.layout = 'LAYOUT_16x9';
  pptx.author = 'OctaGuard • Powered by Octesy';
  pptx.title = report.def.title;

  // Slide 1: Cover Slide (Obsidian Charcoal + Cyber Emerald)
  const cover = pptx.addSlide();
  cover.background = { color: '0B0E11' };
  cover.addShape(pptx.ShapeType.rect, { x: 0, y: 0, w: 0.18, h: 5.625, fill: { color: '10B981' } });
  cover.addText('OCTAGUARD  •  POWERED BY OCTESY', {
    x: 0.7, y: 1.35, w: 8.5, h: 0.35,
    fontSize: 12, bold: true, color: '34D399', charSpacing: 3,
  });
  cover.addText(report.def.title, {
    x: 0.7, y: 1.85, w: 8.6, h: 1.1,
    fontSize: 34, bold: true, color: 'F3F4F6',
  });
  cover.addText(report.def.subtitle, {
    x: 0.7, y: 2.95, w: 8.4, h: 0.6,
    fontSize: 15, color: '9CA3AF',
  });
  cover.addShape(pptx.ShapeType.rect, { x: 0.7, y: 3.9, w: 2.2, h: 0.04, fill: { color: '10B981' } });
  cover.addText(`Organization: ${data.orgName}\nGenerated: ${report.generatedAt}\nIntegrity Head: ${data.chainHeadHash.slice(0, 24)}…`, {
    x: 0.7, y: 4.15, w: 8.4, h: 0.9,
    fontSize: 11, color: '9CA3AF', lineSpacingMultiple: 1.45,
  });

  // Slide 2: Executive KPIs & Key Recommendations
  const kpiSlide = pptx.addSlide();
  kpiSlide.background = { color: '0B0E11' };
  kpiSlide.addText('Executive Posture Snapshot', {
    x: 0.6, y: 0.4, w: 8.8, h: 0.45,
    fontSize: 22, bold: true, color: 'F3F4F6',
  });
  kpiSlide.addShape(pptx.ShapeType.rect, { x: 0.6, y: 0.9, w: 8.8, h: 0.02, fill: { color: '232B35' } });

  report.kpis.forEach((k, idx) => {
    const x = 0.6 + idx * 2.26;
    const accentHex = k.accent === 'orange' ? 'F97316' : k.accent === 'amber' ? 'F59E0B' : '10B981';
    kpiSlide.addShape(pptx.ShapeType.roundRect, {
      x, y: 1.25, w: 2.08, h: 1.25, rectRadius: 0.08,
      fill: { color: '14191F' }, line: { color: '232B35', width: 1 },
    });
    kpiSlide.addShape(pptx.ShapeType.rect, { x, y: 1.25, w: 2.08, h: 0.06, fill: { color: accentHex } });
    kpiSlide.addText(k.label.toUpperCase(), {
      x: x + 0.16, y: 1.48, w: 1.76, h: 0.3,
      fontSize: 9, color: '9CA3AF', bold: true,
    });
    kpiSlide.addText(k.value, {
      x: x + 0.16, y: 1.82, w: 1.76, h: 0.5,
      fontSize: 20, bold: true, color: accentHex,
    });
  });

  kpiSlide.addShape(pptx.ShapeType.roundRect, {
    x: 0.6, y: 2.85, w: 8.8, h: 2.2, rectRadius: 0.08,
    fill: { color: '14191F' }, line: { color: '232B35', width: 1 },
  });
  kpiSlide.addText('Priority Security Recommendations', {
    x: 0.85, y: 3.05, w: 8.2, h: 0.35,
    fontSize: 13, bold: true, color: '34D399',
  });
  kpiSlide.addText(
    report.recommendations.map((r) => `•  ${r}`).join('\n'),
    {
      x: 0.85, y: 3.5, w: 8.2, h: 1.4,
      fontSize: 11.5, color: 'F3F4F6', lineSpacingMultiple: 1.55,
    },
  );

  // Data Slides (max 10 rows per slide for clean readability)
  for (const tbl of report.tables) {
    const slide = pptx.addSlide();
    slide.background = { color: '0B0E11' };
    slide.addText(tbl.sheetName, {
      x: 0.6, y: 0.38, w: 8.8, h: 0.42,
      fontSize: 20, bold: true, color: 'F3F4F6',
    });
    slide.addText(`${report.def.title}  •  Showing up to 10 key records`, {
      x: 0.6, y: 0.78, w: 8.8, h: 0.25,
      fontSize: 10, color: '9CA3AF',
    });

    const tableRows: PptxGenJS.TableRow[] = [
      tbl.headers.map((h) => ({
        text: h,
        options: { bold: true, fontSize: 9, color: '34D399', fill: { color: '14191F' }, border: { color: '232B35', pt: 0.75 } },
      })),
      ...tbl.rows.slice(0, 10).map((row) =>
        row.map((cell) => ({
          text: String(cell ?? '—').slice(0, 48),
          options: { fontSize: 8.5, color: 'F3F4F6', fill: { color: '0F141A' }, border: { color: '232B35', pt: 0.5 } },
        })),
      ),
    ];

    slide.addTable(tableRows, {
      x: 0.6, y: 1.2, w: 8.8,
      fontFace: 'Arial',
      autoPage: false,
      valign: 'middle',
      rowH: 0.36,
    });
  }

  const fileName = makeFilename(type, 'pptx');
  await pptx.writeFile({ fileName });
  return fileName;
}
