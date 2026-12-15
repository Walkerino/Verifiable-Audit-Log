#!/usr/bin/env python3
"""Generate clean architectural, attack-vs-defense, and CVSS diagrams for the project report."""

import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches

OUT_DIR = os.path.join(os.path.dirname(__file__), "diagrams")
os.makedirs(OUT_DIR, exist_ok=True)


def draw_box(ax, x, y, w, h, title, subtitle="", facecolor="#F8FAFC", edgecolor="#334155", title_color="#0F172A", lw=1.6):
    box = patches.FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.02,rounding_size=0.02",
        facecolor=facecolor, edgecolor=edgecolor, linewidth=lw
    )
    ax.add_patch(box)
    if subtitle:
        ax.text(x + w / 2, y + h * 0.64, title, ha="center", va="center", fontsize=10, fontweight="bold", color=title_color)
        ax.text(x + w / 2, y + h * 0.30, subtitle, ha="center", va="center", fontsize=8.3, color="#334155")
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=10, fontweight="bold", color=title_color)


def draw_architecture():
    fig, ax = plt.subplots(figsize=(12, 6.8), dpi=200)
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 7.2)
    ax.axis("off")

    ax.text(6.0, 6.92, "CorpOps AppSec Lab — Isolated Docker Infrastructure Architecture",
            ha="center", va="center", fontsize=14, fontweight="bold", color="#0F172A")
    ax.text(6.0, 6.56, "Three isolated Docker bridge networks running side-by-side Vulnerable and Patched environments",
            ha="center", va="center", fontsize=9.5, color="#475569")

    # Left: Client / Exploit Runner / Test Suite
    draw_box(ax, 0.35, 3.6, 2.5, 1.8, "PoC Exploit Suite", "exploits/run_all_exploits.py\ncurl / Browser UI",
             facecolor="#EFF6FF", edgecolor="#2563EB", title_color="#1E3A8A", lw=2)
    draw_box(ax, 0.35, 1.3, 2.5, 1.6, "Security QA Suite", "tests/verify_security.py\n6 Automated Assertions",
             facecolor="#F0FDF4", edgecolor="#16A34A", title_color="#14532D", lw=2)

    # Right: Three Docker Networks
    scenarios = [
        ("net_sqli (Bridge)", 4.55, "Scenario 1: CWE-89 SQL Injection",
         "sqli-vuln (:8101)\nPython + SQLite (f-string SQL)",
         "sqli-patched (:8102)\nPrepared Stmts + PBKDF2 + Non-root"),
        ("net_traversal (Bridge)", 2.48, "Scenario 2: CWE-22 Path Traversal",
         "traversal-vuln (:8201)\nNginx Off-by-Slash -> Backend",
         "traversal-patched (:8202)\nNginx Slash Fix -> Path.resolve()"),
        ("net_cmdi (Bridge)", 0.40, "Scenario 3: CWE-78 Command Injection",
         "cmdi-vuln (:8301)\nsubprocess(shell=True) + root",
         "cmdi-patched (:8302)\nAllowlist + shell=False + Non-root"),
    ]

    for net_name, y_base, header, vuln_txt, patch_txt in scenarios:
        # Outer dashed network box
        net_rect = patches.FancyBboxPatch(
            (3.45, y_base), 8.2, 1.72,
            boxstyle="round,pad=0.02,rounding_size=0.03",
            facecolor="#F8FAFC", edgecolor="#64748B", linestyle="--", linewidth=1.3
        )
        ax.add_patch(net_rect)
        ax.text(3.65, y_base + 1.50, f"{header}   [{net_name}]", ha="left", va="center",
                fontsize=9.5, fontweight="bold", color="#1E293B")

        draw_box(ax, 3.7, y_base + 0.16, 3.65, 1.05,
                 vuln_txt.splitlines()[0], vuln_txt.splitlines()[1],
                 facecolor="#FEF2F2", edgecolor="#DC2626", title_color="#991B1B")
        draw_box(ax, 7.75, y_base + 0.16, 3.65, 1.05,
                 patch_txt.splitlines()[0], patch_txt.splitlines()[1],
                 facecolor="#F0FDF4", edgecolor="#16A34A", title_color="#166534")

        # Arrows from left tools into network
        ax.annotate("", xy=(3.43, y_base + 0.9), xytext=(2.88, 4.4),
                    arrowprops=dict(arrowstyle="->", color="#2563EB", lw=1.4, connectionstyle="arc3,rad=0.05"))
        ax.annotate("", xy=(3.43, y_base + 0.55), xytext=(2.88, 2.1),
                    arrowprops=dict(arrowstyle="->", color="#16A34A", lw=1.3, linestyle=":", connectionstyle="arc3,rad=-0.05"))

    plt.tight_layout()
    plt.savefig(os.path.join(OUT_DIR, "architecture.png"), dpi=200, bbox_inches="tight")
    plt.close(fig)


def draw_exploit_vs_defense():
    fig, ax = plt.subplots(figsize=(12, 6.2), dpi=200)
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 6.6)
    ax.axis("off")

    ax.text(6.0, 6.25, "Attack Vector vs. Defense-in-Depth Mitigation Flow",
            ha="center", va="center", fontsize=14, fontweight="bold", color="#0F172A")

    rows = [
        (4.35, "CWE-89\nSQL Injection",
         "POST /api/login\n{\"username\": \"admin' -- \"}",
         "f\"WHERE username='{u}'\"\nAuth Bypass + UNION Dump",
         "Prepared Query (?)\n+ PBKDF2 + Regex Reject"),
        (2.45, "CWE-22\nPath Traversal",
         "GET /public../secrets/\n?file=../../../../etc/passwd",
         "Nginx Off-by-Slash &\nos.path.join() Escape",
         "location /public/ +\nPath.resolve().is_relative_to()"),
        (0.55, "CWE-78\nCmd Injection",
         "GET /api/diagnose?host=\nlocalhost && cat deploy_key",
         "subprocess(shell=True)\nArbitrary Root Shell RCE",
         "RFC-1123/IP Allowlist +\nshell=False + Non-root"),
    ]

    ax.text(1.4, 5.75, "Vulnerability", ha="center", va="center", fontsize=10.5, fontweight="bold", color="#334155")
    ax.text(4.0, 5.75, "Malicious Payload", ha="center", va="center", fontsize=10.5, fontweight="bold", color="#991B1B")
    ax.text(7.05, 5.75, "Vulnerable Execution (EXPLOITED)", ha="center", va="center", fontsize=10.5, fontweight="bold", color="#991B1B")
    ax.text(10.25, 5.75, "Patched Controls (BLOCKED)", ha="center", va="center", fontsize=10.5, fontweight="bold", color="#166534")

    for y, cwe, payload, vuln, patch in rows:
        draw_box(ax, 0.35, y, 2.1, 1.15, cwe.splitlines()[0], cwe.splitlines()[1],
                 facecolor="#EFF6FF", edgecolor="#2563EB", title_color="#1E3A8A")
        draw_box(ax, 2.75, y, 2.5, 1.15, payload.splitlines()[0], payload.splitlines()[1],
                 facecolor="#FFF7ED", edgecolor="#EA580C", title_color="#9A3412")
        draw_box(ax, 5.65, y, 2.8, 1.15, vuln.splitlines()[0], vuln.splitlines()[1],
                 facecolor="#FEF2F2", edgecolor="#DC2626", title_color="#991B1B")
        draw_box(ax, 8.85, y, 2.8, 1.15, patch.splitlines()[0], patch.splitlines()[1],
                 facecolor="#F0FDF4", edgecolor="#16A34A", title_color="#166534")

        ax.annotate("", xy=(2.73, y + 0.57), xytext=(2.47, y + 0.57), arrowprops=dict(arrowstyle="->", color="#475569", lw=1.6))
        ax.annotate("", xy=(5.63, y + 0.57), xytext=(5.27, y + 0.57), arrowprops=dict(arrowstyle="->", color="#DC2626", lw=1.6))
        ax.annotate("", xy=(8.83, y + 0.57), xytext=(8.47, y + 0.57), arrowprops=dict(arrowstyle="->", color="#16A34A", lw=1.6, linestyle="--"))

    plt.tight_layout()
    plt.savefig(os.path.join(OUT_DIR, "exploit_vs_defense.png"), dpi=200, bbox_inches="tight")
    plt.close(fig)


def draw_cvss_chart():
    fig, ax = plt.subplots(figsize=(10.5, 4.5), dpi=200)
    labels = [
        "Scenario 3: OS Command Injection\n(CWE-78 | Ref: CVE-2023-6019)",
        "Scenario 2: Path Traversal\n(CWE-22 | Ref: CVE-2021-41773)",
        "Scenario 1: SQL Injection\n(CWE-89 | Ref: CVE-2023-34362)",
    ]
    vuln_scores = [9.8, 7.5, 9.8]
    patched_scores = [0.0, 0.0, 0.0]

    y = [0, 1, 2]
    height = 0.34

    bars_v = ax.barh([i + height / 2 for i in y], vuln_scores, height=height, color="#DC2626", label="Vulnerable Container (Unmitigated CVSS v3.1)")
    bars_p = ax.barh([i - height / 2 for i in y], [0.2 if s == 0 else s for s in patched_scores], height=height, color="#16A34A", label="Patched Container (Verified Mitigated = 0.0)")

    for bar, score in zip(bars_v, vuln_scores):
        severity = "CRITICAL" if score >= 9.0 else "HIGH"
        ax.text(score + 0.15, bar.get_y() + bar.get_height() / 2, f"{score:.1f} ({severity})",
                va="center", ha="left", fontsize=9.5, fontweight="bold", color="#991B1B")

    for bar in bars_p:
        ax.text(0.35, bar.get_y() + bar.get_height() / 2, "0.0 (Mitigated / All PoCs Blocked)",
                va="center", ha="left", fontsize=9, fontweight="bold", color="#166534")

    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=9.5, fontweight="bold", color="#1E293B")
    ax.set_xlim(0, 11.8)
    ax.set_xlabel("CVSS v3.1 Base Score (0.0 – 10.0)", fontsize=10, fontweight="bold", color="#1E293B")
    ax.set_title("CVSS v3.1 Severity Comparison: Vulnerable vs. Patched Services", fontsize=12.5, fontweight="bold", color="#0F172A", pad=12)
    ax.grid(axis="x", linestyle="--", alpha=0.4)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="lower right", frameon=True, fontsize=9)

    plt.tight_layout()
    plt.savefig(os.path.join(OUT_DIR, "cvss_comparison.png"), dpi=200, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    draw_architecture()
    draw_exploit_vs_defense()
    draw_cvss_chart()
    print("Generated 3 diagrams successfully.")
