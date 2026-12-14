# 2026-2 Practical Cloud Security PBL

2026년 2학기 인천대학교 Cloud+X **Practical Cloud Security** 수업의 PBL(Project Based Learning) 결과물을 모은 공간입니다. 쿠버네티스 환경에서 워크로드의 시스템 행위, Pod 간 통신, Kubernetes API 사용 기록을 관찰하고, 정상 동작과 보안 이상 행위를 구분하는 방법을 설계·검증했습니다.

## 프로젝트 카테고리

| 카테고리 | 주제 | 참여자 |
| --- | --- | --- |
| [Category 1](category1/) | Pod 내부 행위 탐지 (시스템) | 주효중, 백재선, 김주현, 우경혁, KARIMLI FARID, 유준호 |
| [Category 2](category2/) | Pod 내부 이동 및 통신 탐지 (네트워크) | 김아인, 박재현, 고용운, 박지호, 최종혁, 박현준 |
| [Category 3](category3/) | API/Credential 악용 탐지 | 신창희, 이주영, 박민석, 송유찬, 정봉수, 김동희 |

### 1. Pod 내부 행위 탐지 (시스템)

Pod 안에서 발생하는 프로세스 실행과 파일 접근 등의 시스템 행위를 관찰하고, 정상 작업과 의심스러운 행위를 구분합니다. [프로젝트 보기](category1/)

### 2. Pod 내부 이동 및 통신 탐지 (네트워크)

Pod와 서비스 사이의 통신 흐름을 분석해 정상적인 서비스 경로와 비정상적인 내부 이동·통신을 구분합니다. [프로젝트 보기](category2/)

### 3. API/Credential 악용 탐지

Kubernetes API 호출 및 자격 증명 관련 기록을 분석해 권한 밖의 접근이나 비정상적인 사용 패턴을 탐지합니다. [프로젝트 보기](category3/)

각 카테고리 폴더의 `project*` 디렉터리에서 개별 프로젝트의 구현과 설명을 확인할 수 있습니다.
