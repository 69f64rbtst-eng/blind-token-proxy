# 제3자 고지

이 저장소의 코드는 [MIT](LICENSE)다. 아래 모델은 저장소와 패키지에 **들어 있지 않고**, 사용자가 `btp image-model` 로 따로 넣는다.

## PP-OCRv5 한국어 인식 모델

| | |
|---|---|
| 파일 | `korean_PP-OCRv5_rec_mobile.onnx` |
| SHA-256·크기 상한 | `btp image-model --print-info` (코드의 `blind_token_proxy/image_model.py` 에만 적는다) |
| 원 모델 | [PaddleOCR](https://github.com/PaddlePaddle/PaddleOCR) PP-OCRv5 `korean_PP-OCRv5_mobile_rec`. 저작권은 Baidu 및 PaddleOCR 권리자에게 있다 |
| ONNX 변환본 | [RapidOCR](https://github.com/RapidAI/RapidOCR) v3.10.0 배포본. 이 프로젝트는 내용을 고치지 않았다 |
| 라이선스 | [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) |

## GitHub Release 에 올릴 때 확인할 것

- [ ] 올릴 파일의 SHA-256 이 `btp image-model --print-info` 와 같다
- [ ] 태그는 `v0.4.2`, 파일 이름은 위와 똑같다(다르면 기본 주소가 404)
- [ ] Apache License 2.0 전문을 `LICENSE-PP-OCRv5.txt` 로 함께 올린다
- [ ] 릴리스 설명에 적는다: "PP-OCRv5 Korean recognition model © Baidu / PaddleOCR authors, converted to ONNX by RapidOCR (v3.10.0), unmodified. Licensed under Apache License 2.0."
- [ ] 이 저장소의 MIT 라이선스는 모델에 적용되지 않는다고 적는다
- [ ] 초안이 아니라 공개 릴리스다. 올린 뒤 `btp image-model` 로 받아 본다
- [ ] `.onnx` 파일은 Git 커밋에 넣지 않는다
