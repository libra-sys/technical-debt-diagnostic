#!/usr/bin/env python3
"""
debt-scanner.py - 代码气味静态扫描脚本

功能：
- 扫描Python/JavaScript代码文件中的代码气味
- 识别过长函数、过多参数、深层嵌套、硬编码值、注释死代码等
- 输出结构化的技术债务清单（JSON格式）
- 支持目录批量扫描

Usage:
    python3 debt-scanner.py --file <source.py>
    python3 debt-scanner.py --dir <project/> --ext .py
    python3 debt-scanner.py --file <source.py> --output <report.json>
"""

import os
import re
import json
import argparse
import sys
from typing import List, Dict, Tuple, Optional
from pathlib import Path


# ============================================================
# 语言配置（各语言的阈值）
# ============================================================

LANGUAGE_THRESHOLDS = {
    ".py": {
        "long_function_lines": 50,
        "max_params": 5,
        "max_nesting": 4,
        "god_class_lines": 500,
        "god_class_methods": 20,
    },
    ".js": {
        "long_function_lines": 50,
        "max_params": 5,
        "max_nesting": 4,
        "god_class_lines": 400,
        "god_class_methods": 20,
    },
    ".ts": {
        "long_function_lines": 50,
        "max_params": 5,
        "max_nesting": 4,
        "god_class_lines": 400,
        "god_class_methods": 20,
    },
    ".java": {
        "long_function_lines": 80,
        "max_params": 7,
        "max_nesting": 5,
        "god_class_lines": 600,
        "god_class_methods": 25,
    },
    "default": {
        "long_function_lines": 60,
        "max_params": 5,
        "max_nesting": 4,
        "god_class_lines": 500,
        "god_class_methods": 20,
    }
}

# 严重度定义
SEVERITY = {
    "long_function": "MEDIUM",
    "too_many_params": "MEDIUM",
    "deep_nesting": "HIGH",
    "god_class": "HIGH",
    "magic_number": "LOW",
    "commented_code": "LOW",
    "hardcoded_credential": "CRITICAL",
    "sql_injection_risk": "CRITICAL",
    "duplicate_import": "LOW",
}

PRIORITY_MAP = {
    "CRITICAL": "P0",
    "HIGH": "P1",
    "MEDIUM": "P2",
    "LOW": "P3",
}

# 硬编码凭证检测模式
CREDENTIAL_PATTERNS = [
    r'(password|passwd|pwd|secret|api_key|apikey|token|auth)\s*=\s*["\'][^"\']{4,}["\']',
    r'(PASSWORD|SECRET|API_KEY)\s*=\s*["\'][^"\']{4,}["\']',
    r'Bearer\s+[A-Za-z0-9\-._~+/]{20,}',
]

# SQL注入风险模式
SQL_INJECTION_PATTERNS = [
    r'execute\s*\(\s*["\'][^"\']*%s[^"\']*["\']',
    r'cursor\.execute\s*\(\s*f["\']',
    r'query\s*=\s*["\'][^"\']*\+\s*\w+',
]

# 神奇数字模式（排除0和1）
MAGIC_NUMBER_PATTERN = r'\b(?!0\b|1\b)\d{2,}\b'


def get_thresholds(file_ext: str) -> Dict:
    return LANGUAGE_THRESHOLDS.get(file_ext.lower(), LANGUAGE_THRESHOLDS["default"])


def scan_file(filepath: str) -> List[Dict]:
    """扫描单个文件，返回技术债务列表"""
    issues = []
    
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
            lines = content.split('\n')
    except (IOError, OSError) as e:
        return [{"error": str(e), "file": filepath}]
    
    ext = Path(filepath).suffix.lower()
    thresholds = get_thresholds(ext)
    
    # === 扫描1: 过长函数 ===
    func_start = None
    func_name = None
    brace_count = 0
    
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        
        # Python函数定义
        py_func_match = re.match(r'^def\s+(\w+)\s*\(', stripped)
        if py_func_match and ext == ".py":
            if func_start and (i - func_start) > thresholds["long_function_lines"]:
                issues.append({
                    "type": "long_function",
                    "severity": SEVERITY["long_function"],
                    "priority": PRIORITY_MAP[SEVERITY["long_function"]],
                    "file": filepath,
                    "line": func_start,
                    "detail": f"函数 '{func_name}' 长度 {i - func_start} 行（阈值: {thresholds['long_function_lines']} 行）",
                    "fix_days": 0.5,
                })
            func_start = i
            func_name = py_func_match.group(1)
        
        # === 扫描2: 深层嵌套 ===
        indent_level = (len(line) - len(line.lstrip())) // 4
        if indent_level > thresholds["max_nesting"] and stripped:
            issues.append({
                "type": "deep_nesting",
                "severity": SEVERITY["deep_nesting"],
                "priority": PRIORITY_MAP[SEVERITY["deep_nesting"]],
                "file": filepath,
                "line": i,
                "detail": f"嵌套深度 {indent_level} 层（阈值: {thresholds['max_nesting']} 层）",
                "fix_days": 1,
            })
        
        # === 扫描3: 硬编码凭证 ===
        for pattern in CREDENTIAL_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                issues.append({
                    "type": "hardcoded_credential",
                    "severity": SEVERITY["hardcoded_credential"],
                    "priority": PRIORITY_MAP[SEVERITY["hardcoded_credential"]],
                    "file": filepath,
                    "line": i,
                    "detail": f"疑似硬编码凭证（需人工验证）",
                    "fix_days": 0.5,
                })
                break
        
        # === 扫描4: SQL注入风险 ===
        for pattern in SQL_INJECTION_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                issues.append({
                    "type": "sql_injection_risk",
                    "severity": SEVERITY["sql_injection_risk"],
                    "priority": PRIORITY_MAP[SEVERITY["sql_injection_risk"]],
                    "file": filepath,
                    "line": i,
                    "detail": "疑似SQL注入风险（字符串拼接SQL，需人工验证）",
                    "fix_days": 1,
                })
                break
        
        # === 扫描5: 神奇数字 ===
        if not stripped.startswith('#') and not stripped.startswith('//'):
            magic_nums = re.findall(MAGIC_NUMBER_PATTERN, stripped)
            if len(magic_nums) >= 2:
                issues.append({
                    "type": "magic_number",
                    "severity": SEVERITY["magic_number"],
                    "priority": PRIORITY_MAP[SEVERITY["magic_number"]],
                    "file": filepath,
                    "line": i,
                    "detail": f"存在魔法数字: {magic_nums[:3]}",
                    "fix_days": 0.2,
                })
    
    # === 扫描6: 过多参数（函数定义行）===
    param_pattern = r'def\s+\w+\s*\(([^)]+)\)'  # Python
    for i, line in enumerate(lines, 1):
        match = re.search(param_pattern, line)
        if match:
            params = [p.strip() for p in match.group(1).split(',') if p.strip() and p.strip() != 'self']
            if len(params) > thresholds["max_params"]:
                issues.append({
                    "type": "too_many_params",
                    "severity": SEVERITY["too_many_params"],
                    "priority": PRIORITY_MAP[SEVERITY["too_many_params"]],
                    "file": filepath,
                    "line": i,
                    "detail": f"函数参数过多: {len(params)} 个（阈值: {thresholds['max_params']} 个）",
                    "fix_days": 0.5,
                })
    
    # === 扫描7: 注释死代码 ===
    consecutive_commented = 0
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith('#') and len(stripped) > 20:
            consecutive_commented += 1
            if consecutive_commented >= 8:
                issues.append({
                    "type": "commented_code",
                    "severity": SEVERITY["commented_code"],
                    "priority": PRIORITY_MAP[SEVERITY["commented_code"]],
                    "file": filepath,
                    "line": i - consecutive_commented + 1,
                    "detail": f"连续 {consecutive_commented} 行注释代码块（可能为注释死代码）",
                    "fix_days": 0.2,
                })
                consecutive_commented = 0
        else:
            consecutive_commented = 0
    
    return issues


def generate_summary(all_issues: List[Dict]) -> Dict:
    """生成扫描摘要"""
    p0 = [i for i in all_issues if i.get("priority") == "P0"]
    p1 = [i for i in all_issues if i.get("priority") == "P1"]
    p2 = [i for i in all_issues if i.get("priority") == "P2"]
    p3 = [i for i in all_issues if i.get("priority") == "P3"]
    
    total_fix_days = sum(i.get("fix_days", 0) for i in all_issues if "fix_days" in i)
    
    health_score = max(0, 100 - len(p0) * 20 - len(p1) * 5 - len(p2) * 2 - len(p3))
    if health_score >= 80:
        health_grade = "A"
    elif health_score >= 60:
        health_grade = "B"
    elif health_score >= 40:
        health_grade = "C"
    else:
        health_grade = "D"
    
    type_counts = {}
    for issue in all_issues:
        t = issue.get("type", "unknown")
        type_counts[t] = type_counts.get(t, 0) + 1
    
    return {
        "total_issues": len(all_issues),
        "p0_count": len(p0),
        "p1_count": len(p1),
        "p2_count": len(p2),
        "p3_count": len(p3),
        "total_fix_days": round(total_fix_days, 1),
        "health_grade": health_grade,
        "health_score": health_score,
        "issue_types": type_counts,
    }


def main():
    parser = argparse.ArgumentParser(description="debt-scanner.py — 代码气味静态扫描")
    parser.add_argument("--file", "-f", help="单文件扫描路径")
    parser.add_argument("--dir", "-d", help="目录扫描路径")
    parser.add_argument("--ext", default=".py", help="目录扫描文件扩展名（默认.py）")
    parser.add_argument("--output", "-o", help="输出JSON文件路径")
    args = parser.parse_args()
    
    all_issues = []
    
    if args.file:
        if not os.path.exists(args.file):
            print(f"错误: 文件不存在 — {args.file}", file=sys.stderr)
            sys.exit(1)
        all_issues = scan_file(args.file)
    elif args.dir:
        if not os.path.isdir(args.dir):
            print(f"错误: 目录不存在 — {args.dir}", file=sys.stderr)
            sys.exit(1)
        for root, dirs, files in os.walk(args.dir):
            # 跳过常见非源码目录
            dirs[:] = [d for d in dirs if d not in ['.git', 'node_modules', '__pycache__', '.venv', 'dist', 'build']]
            for fname in files:
                if fname.endswith(args.ext):
                    fpath = os.path.join(root, fname)
                    all_issues.extend(scan_file(fpath))
    else:
        parser.print_help()
        sys.exit(1)
    
    summary = generate_summary(all_issues)
    result = {"summary": summary, "issues": all_issues}
    
    # 打印摘要
    print("=" * 50)
    print("🔍 技术债务扫描结果")
    print("=" * 50)
    print(f"综合健康度: {summary['health_grade']}级 ({summary['health_score']}/100)")
    print(f"总债务数: {summary['total_issues']} 条")
    print(f"  P0（紧急）: {summary['p0_count']}")
    print(f"  P1（高优）: {summary['p1_count']}")
    print(f"  P2（中优）: {summary['p2_count']}")
    print(f"  P3（积压）: {summary['p3_count']}")
    print(f"预计修复总成本: {summary['total_fix_days']} 人天")
    print()
    
    for issue in sorted(all_issues, key=lambda x: x.get("priority", "P3")):
        if "error" not in issue:
            print(f"[{issue['priority']}] [{issue['severity']}] {issue['type']}")
            print(f"  位置: {issue['file']}:{issue.get('line', '?')}")
            print(f"  详情: {issue['detail']}")
    
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        print(f"\n✅ 详细结果已保存: {args.output}")


if __name__ == "__main__":
    main()
