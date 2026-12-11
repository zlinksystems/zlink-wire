# zlink-wire

ZLink 서비스 와이어 프로토콜의 계약 저장소 초안이다. zlink 저장소의 `framework/runtime/protocol`(origin/main 606aff5e36)에서 복사했으며, 이슈 #6532의 로컬 골격이다.

## 이 저장소가 소유하는 것

- `schema/`: 와이어 계약의 원본이다. `service-wire-v1.schema.json`과 `channel-header-v1.proto`를 둔다.
- `golden/`: schema가 참조하는 골든 픽스처(json 30개, txt 1개)이다.
- `gen/`: 검증기와 생성기(`validate-*`, `generate-*`, `render-*`, `verify-*`, `aggregate-storage.mjs` 등)와 `package.json`, `package-lock.json`이다.
- `generated/`: 생성기가 만든 결과물이다. 생성 결과 대조 검사(`gen/generate-service-wire-codecs.mjs --check`)가 schema와 생성 결과의 일치를 확인한다.

현재 `generated/`는 원본 구조(`cpp`, `dotnet`, `jvm`, `node`, `fixtures`)를 그대로 복사한 것이다. 이후 언어별 생성 모듈 단위로 나눌 후보이며, 지금은 나누지 않았다.

## Runtime과의 관계

- 각 언어 Runtime은 이 저장소를 버전 tag로 고정하여 참조한다.
- 생성 모듈에는 손으로 작성한 코드를 두지 않는다. 모든 내용은 `schema/`와 `gen/`에서 생성한다.

## 검증

생성기는 protobuf 필드 주석의 값 종류와 생산처 인용 형식, runtime 규칙의 절 anchor 형식을 검사한다.
`npm test`를 실행하려면 PATH에 proto3 optional을 지원하는 `protoc`가 있어야 한다.

```
cd gen
npm ci --ignore-scripts
npm test
```

## 초안 상태

- 원본의 Runtime 복사본 경로(`languages/node/...`)는 이 저장소 밖이므로 manifest에서 제거하거나 `generated/node/runtime-copy/`로 옮겼다.
- 원본의 `README.ko.md`, `W-1-codec-generator-adoption.md`, `etcd/`, `fixtures/`는 이 초안에 복사하지 않았다.

## 문서

- `generated/cpp/service_wire_codec_*.hpp`의 군 이름·타입 배치는 생성 결과이며 공개 계약이 아니다(릴리스 간 보장하지 않음).
- [`docs/service-wire-assets.ko.md`](docs/service-wire-assets.ko.md): 파일별 설명·검증 명령(옛 zlink `framework/runtime/protocol/README.ko.md`)
- [`docs/W-1-codec-generator-adoption.md`](docs/W-1-codec-generator-adoption.md): codec 생성기 채택 순서 메모(옛 zlink `framework/runtime/protocol/W-1-codec-generator-adoption.md`)
