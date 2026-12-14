#!/usr/bin/env python3
"""Generate an editable 11-slide Korean presentation from verified local metrics."""

import json
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
CP4 = json.loads((ROOT / "results/cp4-summary.json").read_text())
CP5 = json.loads((ROOT / "results/cp5-defense-summary.json").read_text())
assert CP4["episode_count"] == 60 and CP5["episode_count"] == 15
assert CP4["baselines"]["P"]["TP"] == 30 and CP4["x01"]["linked_A4"] == 5
FONT = "Noto Sans CJK KR"
BG = RGBColor(12, 24, 43)
PANEL = RGBColor(23, 42, 66)
PANEL2 = RGBColor(31, 55, 82)
WHITE = RGBColor(239, 246, 252)
MUTED = RGBColor(162, 183, 202)
CYAN = RGBColor(61, 211, 218)
GOLD = RGBColor(244, 185, 76)
RED = RGBColor(241, 108, 115)
GREEN = RGBColor(115, 218, 167)
prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)


def rect(slide, x, y, w, h, fill=PANEL, line=None, radius=True):
    kind = MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE
    shape = slide.shapes.add_shape(kind, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill
    if line is None:
        shape.line.fill.background()
    else:
        shape.line.color.rgb = line
        shape.line.width = Pt(1.4)
    return shape


def text(slide, value, x, y, w, h, size=20, color=WHITE, bold=False, align=None):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = box.text_frame
    frame.clear()
    frame.word_wrap = True
    frame.margin_left = Inches(0.03)
    frame.margin_right = Inches(0.03)
    frame.margin_top = Inches(0.02)
    frame.margin_bottom = Inches(0.01)
    frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    for i, line in enumerate(value.split("\n")):
        p = frame.paragraphs[0] if i == 0 else frame.add_paragraph()
        p.text = line
        if align is not None:
            p.alignment = align
        p.space_after = Pt(0)
        p.font.name = FONT
        p.font.size = Pt(size)
        p.font.bold = bold
        p.font.color.rgb = color
    return box


def slide(title, eyebrow, source, number):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    s.background.fill.solid()
    s.background.fill.fore_color.rgb = BG
    rect(s, 0.45, 0.32, 0.08, 0.58, CYAN, radius=False)
    text(s, eyebrow.upper(), 0.65, 0.25, 8.0, 0.27, 10, CYAN, True)
    text(s, title, 0.65, 0.55, 12.1, 0.65, 27, WHITE, True)
    rect(s, 0.65, 7.08, 12.0, 0.012, PANEL2, radius=False)
    text(s, source, 0.68, 7.14, 11.2, 0.20, 8.1, MUTED)
    text(s, f"{number:02d} / 11", 11.85, 7.13, 0.8, 0.22, 8.5, CYAN, True, PP_ALIGN.RIGHT)
    return s


def card(slide_obj, x, y, w, h, heading, body, accent=CYAN, body_size=15):
    rect(slide_obj, x, y, w, h)
    rect(slide_obj, x + 0.18, y + 0.22, 0.06, 0.42, accent, radius=False)
    text(slide_obj, heading, x + 0.38, y + 0.18, w - 0.55, 0.48, 18, accent, True)
    text(slide_obj, body, x + 0.32, y + 0.82, w - 0.64, h - 1.02, body_size, WHITE)


def pill(slide_obj, x, y, w, label, fill=PANEL2, fg=WHITE, size=13):
    rect(slide_obj, x, y, w, 0.45, fill)
    text(slide_obj, label, x + 0.04, y + 0.04, w - 0.08, 0.36, size, fg, True, PP_ALIGN.CENTER)


def arrow(slide_obj, x, y, w=0.48, color=CYAN):
    shape = slide_obj.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(x), Inches(y), Inches(w), Inches(0.3))
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background()


# 1 Title
s = slide("KubeChainGuard", "Kubernetes × Blockchain Security PBL",
          "전용 kind + Anvil · 2026-11-26 실측 · TEST 토큰만 사용", 1)
text(s, "서비스 계정 오용에서 무승인 토큰 이전까지\n교차 계층 증거와 방어 경계를 검증", 0.72, 1.55, 8.0, 1.5, 24, WHITE, True)
for x, big, small, accent in ((0.75, "60", "탐지 에피소드", CYAN),
                              (3.35, "15", "방어 에피소드", GREEN),
                              (5.95, "5/5", "A4 사건 연결", GOLD)):
    rect(s, x, 4.55, 2.3, 1.4)
    text(s, big, x + 0.18, 4.72, 1.9, 0.57, 31, accent, True)
    text(s, small, x + 0.18, 5.38, 1.9, 0.25, 12, MUTED)
for i, fill in enumerate((CYAN, PANEL2, CYAN)):
    sh = s.shapes.add_shape(MSO_SHAPE.HEXAGON, Inches(9.25 + (i % 2) * 1.18), Inches(1.65 + i * 1.32),
                            Inches(1.4), Inches(1.18))
    sh.fill.solid()
    sh.fill.fore_color.rgb = fill
    sh.line.fill.background()
text(s, "API", 9.47, 1.99, 0.95, 0.34, 17, BG, True, PP_ALIGN.CENTER)
text(s, "KEY", 10.64, 3.32, 0.95, 0.34, 17, WHITE, True, PP_ALIGN.CENTER)
text(s, "TX", 9.47, 4.63, 0.95, 0.34, 17, BG, True, PP_ALIGN.CENTER)

# 2 Motivation
s = slide("한 로그만으로는 공격 경로를 완성할 수 없다", "Background & motivation",
          "Kubernetes Audit Metadata · DemoToken receipt/Transfer · Wallet approvals", 2)
card(s, 0.7, 1.55, 5.25, 3.7, "Kubernetes Audit", "누가 어떤 Secret을 요청했는가?\nHTTP 403 또는 200은 관측\n토큰 이전 여부는 알 수 없음", CYAN, 18)
card(s, 7.38, 1.55, 5.25, 3.7, "Blockchain Transfer", "얼마가 누구에게 옮겨졌는가?\nreceipt와 실제 Transfer는 관측\n업무 승인 여부는 알 수 없음", GOLD, 18)
arrow(s, 6.17, 3.1, 0.7)
rect(s, 3.52, 5.68, 6.3, 0.69, PANEL2)
text(s, "감사 + 승인 + 체인 근거를 같은 실행에서 비교", 3.68, 5.83, 5.98, 0.32, 18, WHITE, True, PP_ALIGN.CENTER)

# 3 Incident
s = slide("실제 사건과 본 실험의 경계를 분리", "Real-world incident",
          "출처: Unit 42, Understanding Current Threats to Kubernetes Environments", 3)
steps = [("개발자 세션", "권한 있는 클라우드 세션 악용"), ("악성 파드", "운영 클러스터에 배포"),
         ("SA 토큰", "높은 권한 신원 노출"), ("Secret 열거", "Kubernetes API 이용"),
         ("금융 확장", "백엔드 침해로 확대")]
for i, (head, body) in enumerate(steps):
    x = 0.7 + i * 2.55
    rect(s, x, 2.1, 2.18, 2.08, PANEL if i < 4 else PANEL2)
    text(s, f"0{i+1}", x + 0.15, 2.27, 0.55, 0.35, 14, CYAN, True)
    text(s, head, x + 0.15, 2.72, 1.87, 0.38, 17, WHITE, True)
    text(s, body, x + 0.15, 3.24, 1.87, 0.62, 11.5, MUTED)
    if i < 4:
        arrow(s, x + 2.24, 2.98, 0.25, GOLD)
rect(s, 0.75, 5.05, 11.8, 1.05, PANEL2)
text(s, "본 프로젝트의 Treasury Secret → 직접 ERC-20 TEST 이전은 별도 교육용 PoC", 1.05, 5.27, 11.2, 0.56, 19, GOLD, True, PP_ALIGN.CENTER)

# 4 RQ
s = slide("세 가지 질문과 한 가지 해석 원칙", "Problem statement",
          "RQ1~RQ3: docs/FINAL_REPORT.md · 탐지 수치: results/cp4-summary.json", 4)
card(s, 0.65, 1.65, 3.95, 3.5, "RQ1 · API 맥락", "서비스 계정·리소스·응답 상태로 민감한 Secret 접근을 구분할 수 있는가?", CYAN, 18)
card(s, 4.7, 1.65, 3.95, 3.5, "RQ2 · 승인 대조", "Wallet 승인 기록과 성공한 온체인 이전을 맞춰 Audit의 관측 공백을 메울 수 있는가?", GOLD, 18)
card(s, 8.75, 1.65, 3.95, 3.5, "RQ3 · 사건 연결", "동일 입력의 단순 합집합에 비해 상관분석은 어떤 추가 맥락을 제공하는가?", GREEN, 18)
pill(s, 3.05, 5.72, 7.25, "RQ3의 가치를 Precision/Recall 개선으로 가정하지 않음", PANEL2, WHITE, 15)

# 5 Threat
s = slide("공격자는 웹 파드 코드 실행에서 시작", "Threat model",
          "초기 코드 실행은 관리자 kubectl exec로 모의 · 실제 RCE 개발 없음", 5)
flow = [("01", "웹 파드", "통제된 코드 실행"), ("02", "SA 토큰", "API 자격증명"),
        ("03", "wallet Secret", "Treasury 테스트 키"), ("04", "100 TEST", "승인 없는 이전")]
for i, (n, head, body) in enumerate(flow):
    x = 0.75 + i * 3.13
    rect(s, x, 2.13, 2.65, 2.45, PANEL)
    text(s, n, x + 0.18, 2.28, 0.62, 0.46, 21, CYAN, True)
    text(s, head, x + 0.18, 2.92, 2.3, 0.48, 20, WHITE, True)
    text(s, body, x + 0.18, 3.63, 2.3, 0.54, 14, MUTED)
    if i < 3:
        arrow(s, x + 2.73, 3.17, 0.32, GOLD)
pill(s, 1.0, 5.5, 5.15, "공격자에게 관리자 승인 토큰 없음", PANEL2, WHITE, 15)
pill(s, 7.18, 5.5, 5.15, "성공 판정: receipt + Transfer + 잔액", PANEL2, WHITE, 15)

# 6 Architecture
s = slide("세 소스가 하나의 실험 실행으로 모인다", "Kubernetes + blockchain testbed",
          "kind v1.32.2 · Anvil 31337 · DemoToken 1,000 TEST · Metadata 감사", 6)
card(s, 0.55, 1.58, 3.0, 1.65, "web / dApp", "조회 전용 · web-sa", CYAN, 14)
card(s, 5.15, 1.58, 3.0, 1.65, "wallet API", "관리자 승인 · SQLite", GOLD, 14)
card(s, 9.75, 1.58, 3.0, 1.65, "chain / Anvil", "DemoToken receipt", GREEN, 14)
arrow(s, 3.83, 2.16, 0.9)
arrow(s, 8.43, 2.16, 0.9)
for x, head in ((0.68, "Audit Metadata"), (5.27, "승인 hash"), (9.87, "Transfer + receipt")):
    rect(s, x, 3.8, 2.77, 0.75, PANEL2)
    text(s, head, x + 0.12, 3.95, 2.53, 0.36, 16, WHITE, True, PP_ALIGN.CENTER)
rect(s, 3.75, 5.15, 5.8, 1.04, PANEL2, CYAN)
text(s, "정규화 수집기 → K01/K02/B01/X01", 4.02, 5.41, 5.26, 0.42, 20, CYAN, True, PP_ALIGN.CENTER)

# 7 Attack evidence
s = slide("취약 기준선: 승인 없는 100 TEST 이전", "Attack PoC · Recorded Demo",
          "출처: results/cp5-defense.json D0 3/3 · Secret/JWT/키 원문 미표시", 7)
card(s, 0.82, 1.75, 3.65, 3.1, "Secret GET 200", "웹 파드 SA 토큰\n취약 wallet RoleBinding\nweb-sa 감사 이벤트", CYAN, 17)
card(s, 4.84, 1.75, 3.65, 3.1, "승인 0건", "Wallet API 우회\n공격 txHash에 대한\n승인 레코드 없음", RED, 17)
card(s, 8.87, 1.75, 3.65, 3.1, "100 TEST 이전", "receipt = 1\nTreasury 1,000 → 900\nAttacker 0 → 100", GOLD, 17)
arrow(s, 4.53, 3.06, 0.27)
arrow(s, 8.56, 3.06, 0.27)
pill(s, 3.83, 5.42, 5.66, "Recorded Demo — prior live run", PANEL2, GOLD, 16)

# 8 Rules
s = slide("K01 + B01을 X01이 사건으로 연결", "Detection engine",
          "CP4 원래 규칙: K01/K02/B01/X01 · CP5 LIST/WATCH 확장은 별도", 8)
card(s, 0.72, 1.62, 2.85, 2.05, "K01", "Secret API 접근\n403 / 200 구분", CYAN, 16)
card(s, 3.72, 1.62, 2.85, 2.05, "K02", "60초 내 5회\n민감 리소스 요청", CYAN, 16)
card(s, 6.72, 1.62, 2.85, 2.05, "B01", "성공 Transfer\n확정 승인 불일치", GOLD, 16)
card(s, 9.72, 1.62, 2.85, 2.05, "X01", "K01 성공 + B01\n10분 내 관계", GREEN, 16)
rect(s, 0.86, 4.35, 11.6, 1.54, PANEL2)
text(s, "동일 episode_id   +   동일 chain_execution_id   +   동일 Treasury", 1.11, 4.69, 11.08, 0.54, 20, WHITE, True, PP_ALIGN.CENTER)
text(s, "실험 제어기가 episode_id를 부여함 · 운영 환경의 사건 분할 능력은 미검증", 1.13, 5.25, 11.04, 0.34, 13, MUTED, False, PP_ALIGN.CENTER)

# 9 Results native bars
s = slide("B2와 P의 이진 탐지 결과는 같다", "Evaluation results · 60 live episodes",
          "출처: results/cp4-summary.json · 각 구성 동일 30 공격 / 30 정상", 9)
data = [("B0", 0.6667, CYAN), ("B1", 0.5, GOLD), ("B2", 1.0, GREEN), ("P", 1.0, GREEN)]
text(s, "공격 재현율 Recall", 0.87, 1.43, 4.6, 0.42, 17, WHITE, True)
for i, (name, value, color) in enumerate(data):
    y = 2.1 + i * 0.82
    text(s, name, 0.95, y, 0.68, 0.37, 18, WHITE, True)
    rect(s, 1.82, y + 0.06, 6.85, 0.34, PANEL2)
    rect(s, 1.82, y + 0.06, 6.85 * value, 0.34, color, radius=False)
    text(s, f"{value*100:.1f}%", 8.82, y, 1.1, 0.39, 18, color, True)
rect(s, 10.22, 1.75, 2.14, 3.63, PANEL2)
text(s, "X01", 10.52, 2.03, 1.57, 0.48, 20, CYAN, True, PP_ALIGN.CENTER)
text(s, "5/5", 10.47, 2.8, 1.64, 0.67, 32, GREEN, True, PP_ALIGN.CENTER)
text(s, "A4 연결\n잘못된 연결 0", 10.45, 3.79, 1.7, 0.9, 14, WHITE, False, PP_ALIGN.CENTER)
pill(s, 1.15, 5.78, 10.88, "B2·P: TP30 / FP0 / TN30 / FN0  —  통제된 로컬 시나리오에 한정", PANEL2, WHITE, 15)

# 10 Defense
s = slide("새 Secret 획득 경로는 차단, 기유출 키는 잔존", "Defense validation · 15 live episodes",
          "출처: results/cp5-defense-summary.json · 각 조건 3회 새 체인", 10)
headers = [("조건", 1.2), ("SA 토큰", 3.55), ("Secret GET", 5.7), ("무승인 이전", 8.2), ("정상 출금", 10.55)]
for label, x in headers:
    text(s, label, x, 1.67, 2.2, 0.35, 15, CYAN, True)
rows = [("D0 취약", "있음", "200", "3/3 성공", "3/3"),
        ("D1 격리", "없음", "요청 불가", "0/3", "3/3"),
        ("D2 RBAC", "있음", "403", "0/3", "3/3"),
        ("D1+D2", "없음", "요청 불가", "0/3", "3/3"),
        ("기유출 키", "없음", "신규 조회 없음", "3/3 성공", "3/3")]
for i, row in enumerate(rows):
    y = 2.22 + i * 0.73
    rect(s, 0.91, y, 11.6, 0.6, PANEL if i % 2 == 0 else PANEL2)
    for j, (value, x) in enumerate(zip(row, (1.2, 3.55, 5.7, 8.2, 10.55))):
        color = RED if j == 3 and "성공" in value else (GREEN if j == 3 or j == 4 else WHITE)
        text(s, value, x, y + 0.08, 2.07, 0.37, 15, color, j == 0 or j == 3)
pill(s, 2.3, 6.35, 8.75, "D1/D2는 신규 웹 파드 경로 차단 · 이미 가진 Treasury 키는 별도 위험", PANEL2, GOLD, 14)

# 11 Conclusion
s = slide("결론: 관측 결합과 방어 경계", "Conclusion",
          "상세: docs/FINAL_REPORT.md · 영상은 제작되지 않음", 11)
card(s, 0.8, 1.72, 3.8, 3.55, "1 · 관측", "Audit와 체인의 공백을 승인 기록으로 잇는다. B0/B1은 서로 다른 공격을 놓쳤다.", CYAN, 18)
card(s, 4.77, 1.72, 3.8, 3.55, "2 · 설명", "P의 이진 지표는 B2와 같다. X01은 A4의 두 관측을 5/5 연결했다.", GREEN, 18)
card(s, 8.74, 1.72, 3.8, 3.55, "3 · 방어", "D1/D2는 새 Secret 획득을 막는다. 기유출 키는 교체·거래 통제가 필요하다.", GOLD, 18)
text(s, "실시간 경보 지연 · 블록 재조직 · 고부하 · 다중 클러스터는 미평가", 1.08, 5.86, 11.23, 0.52, 17, MUTED, False, PP_ALIGN.CENTER)

target = ROOT / "presentation/KubeChainGuard.pptx"
target.parent.mkdir(parents=True, exist_ok=True)
prs.save(target)
print(f"PPTX slides: {len(prs.slides)} -> {target}")
