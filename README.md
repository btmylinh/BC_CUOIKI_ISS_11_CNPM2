# Đề tài DT0135: Tạo luật YARA từ dữ liệu CTI và kiểm chứng trên metadata mã độc

- Môn học: An toàn và Bảo mật Hệ thống Thông tin
- Sinh viên thực hiện: Bùi Thị Mỹ Linh (MSSV: 1150080145, Lớp: 11_ĐH_CNPM2)
- Giảng viên hướng dẫn: ThS. Phạm Trọng Huynh
- Khóa học: 2022 - 2026

## Nội dung chính

Kho lưu trữ này chứa mã nguồn tái lập bài báo APIARY (Coscia et al., Computers & Security, 2025), mô hình cải tiến APIARY-M (tinh chỉnh trên tập kiểm định nội bộ, điểm Log-Odds cân bằng lớp, luật mềm k/n, lọc báo nhầm kết hợp nén Set-Cover và gắn 10 trường meta truy vết), dữ liệu thực nghiệm, 12 tệp luật YARA cải tiến, 62 ca kiểm thử tự động và 8 hình minh họa dùng trong báo cáo Word.

## Cấu trúc thư mục

```text
BC_CUOIKI_ISS_11_CNPM2/
|-- apiary_paper_reproduction/
|   |-- run_apiary_paper.py          # Tái lập 4 pha bài báo APIARY gốc
|   |-- core/                        # baseline_apiary, fine_tuner, modified_apiary
|   |-- benchmarks/                  # dataset_loader, cti_adapter, run_benchmark
|   |-- tests/                       # 62 ca kiểm thử pytest (3 tệp test)
|   |-- datasets/                    # 4 bộ API chuẩn và dữ liệu MalwareBazaar PE (2020-2026)
|   |-- rules/                       # Luật gốc và thư mục modified/ (12 tệp .yar cải tiến)
|   |-- results/                     # Kết quả JSON và ảnh đối chiếu tái lập
|-- bin/                             # yarac64.exe và yara64.exe (YARA 4.5.5)
|-- data/                            # Dữ liệu tiền xử lý và manifest MalwareBazaar
|-- report_assets/figures/           # 8 hình 300 DPI chèn trong báo cáo Word
|-- Đề bài/                          # Đề bài, bài báo gốc PDF và malwarebazaar_recent.csv
|-- requirements.txt                 # Phiên bản thư viện Python đã khóa
|-- README.md
```

Ghi chú: Tệp nén dữ liệu thô `malwarebazaar_full_csv.zip` (215 MB, vượt giới hạn 100 MB của GitHub) có thể tải từ https://bazaar.abuse.ch/export/. Tập PE đã lọc và chuẩn hóa cho giai đoạn 2020 - 2026 cùng 600 mẫu sạch Windows System32 đã đặt sẵn trong `apiary_paper_reproduction/datasets/malwarebazaar_temporal/`.

## Cài đặt và chạy thử

Yêu cầu: Python 3.10 trở lên trên Windows (các kết quả trong báo cáo chạy trên Python 3.14.4 và YARA 4.5.5).

```powershell
# 1. Cài đặt thư viện
python -m pip install -r requirements.txt

# 2. Chạy 62 ca kiểm thử tự động
python -m pytest -v apiary_paper_reproduction/tests/

# 3. Tái lập kết quả bài báo APIARY gốc (4 bộ dữ liệu API)
python apiary_paper_reproduction/run_apiary_paper.py

# 4. Chạy đối sánh 5 bộ dữ liệu, cắt bỏ mô-đun và đo độ bền luật 2024 - 2026
python -m apiary_paper_reproduction.benchmarks.run_benchmark
```

## Tóm tắt kết quả chính (5-Fold CV, seed = 42)

- Trên 4 bộ API bài báo, kết quả tái lập khớp sát Bảng 4 (Kim 0,833; Syeda 0,959; Maniriho 0,935; Oliveira 0,989).
- Gộp 25 fold trên 5 bộ dữ liệu, APIARY-M Full tăng trung bình +0,0814 điểm F1 (p = 0,0204) và giảm trung bình 542,0 luật (Wilcoxon p = 0,000012).
- Trên tập MalwareBazaar PE, điểm F1 tăng từ 0,344 lên 0,743; độ bền theo năm đạt F1 0,792 (2024), 0,800 (2025), 0,678 (2026).
- Toàn bộ 62/62 ca kiểm thử pytest đạt và 12/12 tệp luật `.yar` cải tiến biên dịch thành công bằng `yarac64.exe` (mã thoát 0).
