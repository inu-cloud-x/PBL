# 발표 자료

`KubeChainGuard.pptx`는 한국어 11장 편집 가능한 PPTX다. `KubeChainGuard.pdf`는 LibreOffice로 렌더한 11쪽 발표/검토용 사본이고, `preview.png`는 전체 미리보기다. `recorded-demo.json`은 이미 실행된 CP4/CP5 결과에서 비밀값 없이 만든 화면 카드 6개다. 영상은 제작하지 않았다.

수치 원본은 `../results/cp4-summary.json`과 `../results/cp5-defense-summary.json`이다. 슬라이드 생성 스크립트는 이 두 파일의 에피소드 수와 핵심 지표를 확인한다. 사용된 도형·막대·도식은 PPTX 기본 개체이므로 편집할 수 있다.

재생성이 필요한 경우 로컬 Python 환경에 `python-pptx`를 설치한다. 아래 명령은 저장소의 lock 파일을 바꾸지 않는다. PDF 생성에는 LibreOffice, 미리보기 생성에는 Poppler와 Pillow가 필요하다.

```bash
uv pip install --python .venv/bin/python python-pptx
.venv/bin/python scripts/build-slides.py
libreoffice -env:UserInstallation=file:///tmp/kcg-lo-profile --headless --convert-to pdf --outdir presentation presentation/KubeChainGuard.pptx
pdfinfo presentation/KubeChainGuard.pdf | grep Pages
.venv/bin/python scripts/build-demo-evidence.py
```

마지막으로 `make verify-final`을 실행해 산출물, 원본 지표, 전용 클러스터의 방어 상태를 확인한다. 발표 대본과 기록 시연 순서는 `../docs/PRESENTATION_SCRIPT.md`와 `../docs/DEMO_RUNBOOK.md`에 있다.
