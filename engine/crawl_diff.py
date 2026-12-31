"""
SpiderX OSS — Historical Crawl Comparison & Diff Engine (crawl_diff.py)

Compares two crawl runs (Crawl A vs Crawl B) to calculate:
- Fixed Issues: Issues present in Crawl A that are absent in Crawl B
- New Regressions: Issues introduced in Crawl B that were not in Crawl A
- Persistent Issues: Issues present in both crawls
- URL Topology Delta: Added pages, deleted pages, status code shifts
- Metadata Changes: Altered titles, descriptions, or canonicals
"""

import json
import time
from typing import Any, Dict


class CrawlDiffEngine:
    def __init__(self, base_crawl: Dict[str, Any], compare_crawl: Dict[str, Any]):
        """
        :param base_crawl: The older / baseline crawl (Crawl A)
        :param compare_crawl: The newer / latest crawl (Crawl B)
        """
        self.base = base_crawl
        self.compare = compare_crawl
        self.base_name = base_crawl.get('name', 'Baseline Crawl')
        self.compare_name = compare_crawl.get('name', 'Compare Crawl')
        self.base_time = base_crawl.get('saved_at', 0)
        self.compare_time = compare_crawl.get('saved_at', int(time.time()))

    @classmethod
    def from_files(cls, base_file_path: str, compare_file_path: str) -> "CrawlDiffEngine":
        with open(base_file_path, 'r', encoding='utf-8') as f:
            base_data = json.load(f)
        with open(compare_file_path, 'r', encoding='utf-8') as f:
            compare_data = json.load(f)
        return cls(base_data, compare_data)

    def compute_diff(self) -> Dict[str, Any]:
        """Calculates the complete diff between the two crawls."""
        base_pages = [p for p in (self.base.get('results') or self.base.get('pages') or []) if isinstance(p, dict)]
        compare_pages = [p for p in (self.compare.get('results') or self.compare.get('pages') or []) if isinstance(p, dict)]

        base_map = {p.get('url'): p for p in base_pages if p.get('url')}
        compare_map = {p.get('url'): p for p in compare_pages if p.get('url')}

        base_urls = set(base_map.keys())
        compare_urls = set(compare_map.keys())

        # 1. URL Delta
        added_urls = sorted(list(compare_urls - base_urls))
        removed_urls = sorted(list(base_urls - compare_urls))
        common_urls = sorted(list(base_urls & compare_urls))

        # 2. Status Code Shifts
        status_shifts = []
        for url in common_urls:
            b_stat = base_map[url].get('status_code')
            if b_stat is None:
                b_stat = base_map[url].get('status')
            c_stat = compare_map[url].get('status_code')
            if c_stat is None:
                c_stat = compare_map[url].get('status')
            if b_stat != c_stat:
                status_shifts.append({
                    'url': url,
                    'old_status': b_stat,
                    'new_status': c_stat
                })

        # 3. Issue Delta (Fixed vs Regressions vs Persistent)
        # Extract issues per page: (url, issue_string)
        base_issues = set()
        for p in base_pages:
            url = p.get('url', '')
            for iss in (p.get('issues') or []):
                iss_text = iss if isinstance(iss, str) else (iss.get('message') or iss.get('issue') or str(iss))
                base_issues.add((url, iss_text))

        compare_issues = set()
        for p in compare_pages:
            url = p.get('url', '')
            for iss in (p.get('issues') or []):
                iss_text = iss if isinstance(iss, str) else (iss.get('message') or iss.get('issue') or str(iss))
                compare_issues.add((url, iss_text))

        fixed_set = base_issues - compare_issues
        regressed_set = compare_issues - base_issues
        persistent_set = base_issues & compare_issues

        fixed_issues = [{'url': u, 'issue': i} for (u, i) in sorted(fixed_set)]
        new_regressions = [{'url': u, 'issue': i} for (u, i) in sorted(regressed_set)]
        persistent_issues = [{'url': u, 'issue': i} for (u, i) in sorted(persistent_set)]

        # 4. Title / Meta Changes
        title_changes = []
        for url in common_urls:
            b_title = base_map[url].get('title') or ''
            c_title = compare_map[url].get('title') or ''
            if b_title != c_title:
                title_changes.append({
                    'url': url,
                    'old_title': b_title,
                    'new_title': c_title
                })

        # Summary KPIs
        summary = {
            'base_pages_count': len(base_urls),
            'compare_pages_count': len(compare_urls),
            'added_pages_count': len(added_urls),
            'removed_pages_count': len(removed_urls),
            'fixed_issues_count': len(fixed_issues),
            'new_regressions_count': len(new_regressions),
            'persistent_issues_count': len(persistent_issues),
            'status_shifts_count': len(status_shifts),
            'title_changes_count': len(title_changes)
        }

        return {
            'summary': summary,
            'base_name': self.base_name,
            'compare_name': self.compare_name,
            'fixed_issues': fixed_issues,
            'new_regressions': new_regressions,
            'persistent_issues': persistent_issues,
            'status_shifts': status_shifts,
            'added_urls': added_urls,
            'removed_urls': removed_urls,
            'title_changes': title_changes
        }

    def render_markdown_report(self) -> str:
        """Generates a clean GitHub-flavored Markdown diff report."""
        diff = self.compute_diff()
        s = diff['summary']

        lines = [
            "# 🔄 SpiderX Crawl Diff Report",
            f"**Baseline Crawl:** `{diff['base_name']}` ({s['base_pages_count']} pages)",
            f"**Compare Crawl:** `{diff['compare_name']}` ({s['compare_pages_count']} pages)",
            "",
            "## 📊 Delta Summary",
            "| Metric | Count | Verdict |",
            "| :--- | :--- | :--- |",
            f"| 🟢 **Fixed Issues** | **{s['fixed_issues_count']}** | Issues successfully resolved |",
            f"| 🔴 **New Regressions** | **{s['new_regressions_count']}** | New defects detected |",
            f"| 🟡 **Persistent Issues** | **{s['persistent_issues_count']}** | Unresolved issues remaining |",
            f"| 📄 **Added Pages** | **{s['added_pages_count']}** | New URLs discovered |",
            f"| 🗑️ **Removed Pages** | **{s['removed_pages_count']}** | Missing / deleted URLs |",
            f"| ⚠️ **Status Code Shifts**| **{s['status_shifts_count']}** | Response code changed |",
            f"| ✏️ **Title Tag Changes** | **{s['title_changes_count']}** | SERP title modifications |",
            ""
        ]

        if diff['fixed_issues']:
            lines.append("## 🟢 Resolved Issues (Top 10)")
            for item in diff['fixed_issues'][:10]:
                lines.append(f"- **{item['issue']}** on `{item['url']}`")
            if len(diff['fixed_issues']) > 10:
                lines.append(f"- *...and {len(diff['fixed_issues']) - 10} more*")
            lines.append("")

        if diff['new_regressions']:
            lines.append("## 🔴 New Regressions / Defects (Action Required)")
            for item in diff['new_regressions'][:10]:
                lines.append(f"- **{item['issue']}** on `{item['url']}`")
            if len(diff['new_regressions']) > 10:
                lines.append(f"- *...and {len(diff['new_regressions']) - 10} more*")
            lines.append("")

        if diff['status_shifts']:
            lines.append("## ⚠️ Status Code Shifts")
            for shift in diff['status_shifts']:
                lines.append(f"- `{shift['url']}`: HTTP {shift['old_status']} ➔ **HTTP {shift['new_status']}**")
            lines.append("")

        return "\n".join(lines)
