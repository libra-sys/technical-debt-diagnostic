#!/bin/bash
# validate.sh - 技术债务诊断报告格式验证
# Usage: ./validate.sh <report.md>

INPUT_FILE="$1"
PASS=true
ERRORS=()

[ -z "$INPUT_FILE" ] && echo "Usage: ./validate.sh <report.md>" && exit 1
[ ! -f "$INPUT_FILE" ] && echo "FAIL: 文件不存在 $INPUT_FILE" && exit 1

echo "=== 技术债务报告格式验证 ==="
echo ""

# Check 1: 必要章节
echo "[1/7] 检查必要章节..."
for section in "执行摘要" "P0" "债务矩阵" "路线图" "成本量化"; do
    if grep -qi "$section" "$INPUT_FILE"; then
        echo "  ✓ $section"
    else
        PASS=false
        ERRORS+=("缺少章节: $section")
        echo "  ✗ 缺少: $section"
    fi
done

# Check 2: P0债务
echo "[2/7] 检查P0紧急债务..."
if grep -qE "P0|紧急" "$INPUT_FILE"; then
    echo "  ✓ P0债务章节存在"
else
    echo "  ⚠ 未找到P0债务标注"
fi

# Check 3: 债务位置信息
echo "[3/7] 检查债务位置信息..."
if grep -qE ":[0-9]+|文件:|行号:|位置:" "$INPUT_FILE"; then
    echo "  ✓ 存在债务位置信息"
else
    PASS=false
    ERRORS+=("债务条目缺少位置信息（文件名/行号）")
    echo "  ✗ 缺少债务位置信息"
fi

# Check 4: 修复成本
echo "[4/7] 检查修复成本字段..."
if grep -qE "人天|修复成本|工时" "$INPUT_FILE"; then
    echo "  ✓ 修复成本字段存在"
else
    PASS=false
    ERRORS+=("缺少修复成本估算（人天）")
    echo "  ✗ 缺少修复成本字段"
fi

# Check 5: Sprint路线图
echo "[5/7] 检查Sprint路线图..."
if grep -qE "Sprint|第[0-9]+周|第[0-9]周" "$INPUT_FILE"; then
    echo "  ✓ Sprint路线图存在"
else
    PASS=false
    ERRORS+=("缺少Sprint路线图")
    echo "  ✗ 缺少Sprint路线图"
fi

# Check 6: 健康度评级
echo "[6/7] 检查健康度评级..."
if grep -qE "健康度|A级|B级|C级|D级|[ABCD]级" "$INPUT_FILE"; then
    echo "  ✓ 健康度评级存在"
else
    echo "  ⚠ 未找到健康度评级（A/B/C/D）"
fi

# Check 7: 安全漏洞免责声明
echo "[7/7] 检查安全漏洞免责声明..."
if grep -qiE "需人工验证|建议运行|静态分析" "$INPUT_FILE"; then
    echo "  ✓ 安全漏洞免责声明存在"
else
    echo "  ⚠ 建议对安全漏洞条目添加'需人工验证'声明"
fi

echo ""
echo "================================"
if [ "$PASS" = true ]; then
    echo "✅ PASS"
    exit 0
else
    echo "❌ FAIL"
    for error in "${ERRORS[@]}"; do echo "  • $error"; done
    exit 1
fi
