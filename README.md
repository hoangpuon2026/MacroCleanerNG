# 🛡️ Macro Cleaner NG

**Diệt virus macro Word/Excel — miễn phí, mã nguồn mở (MIT), không quảng cáo, không chạy ngầm.**
*Design by TrumSo - 0377393907*

Công cụ dành cho giáo viên và người dùng văn phòng: phát hiện và dọn sạch virus macro
(Kangatang...) trong file Office, có sao lưu mọi thao tác — không bao giờ xóa nhầm mất dữ liệu.

## ✨ Tính năng

| Nút | Chức năng |
|---|---|
| 🔍 **Quét** | Quét thư mục bất kỳ, hệ chấm điểm rủi ro (không đoán mò theo từ khóa) |
| 🧹 **Quét và dọn sạch** | Bóc toàn bộ VBA/macro khỏi file, backup trước khi sửa |
| 🎯 **Diệt gốc** | Kill tiến trình Office + quét sâu + dọn file thực thi ẩn trong Office |
| 🔧 **Dọn Registry** | Xóa các khóa Trust Center bị virus chèn |
| 🛡️ **Hardening** | Chặn macro tải từ Internet + 3 luật ASR của Defender + audit Trust Center |
| 🪖 **Lính gác** | Theo dõi Downloads/Documents/Zalo theo thời gian thực (tự động bật) |
| 📦 **Cách ly** | Backup + SHA-256 + manifest, khôi phục từng file hoặc tất cả |
| ↩️ **Khôi phục** | Trả file từ vùng cách ly, kiểm tra hash trước khi ghi |
| 📥 **Sửa luật** | Luật dò load từ file ngoài, ký RSA-2048 — cộng đồng tự đóng góp |
| 💾 **Xuất báo cáo** | TXT / CSV / JSON — đường dẫn, mức nguy hiểm, điểm, hành động |
| ℹ️ **Giới thiệu** | Tự hash chính file đang chạy — tự xác minh tính toàn vẹn |

## 🔒 Cam kết minh bạch

- **KHÔNG có lời gọi mạng nào** trong mã nguồn — không cập nhật tự động, không telemetry,
  không quảng cáo. Firewall sẽ không thấy tiến trình kết nối ra Internet. (Chi tiết: `PRIVACY.txt`)
- **Mã nguồn công khai đầy đủ** (~2000 dòng, dễ đọc) — giấy phép MIT cho mọi mục đích.
- Mọi thao tác phá hủy đều **backup vào `%AppData%\MacroCleanerNG\Quarantine`** trước.
- File "nghi vấn" (điểm thấp) chỉ được liệt kê, **không bao giờ tự sửa**.

## 🔬 Tự xác minh bản build (khuyến khích!)

```bash
# 1. Chạy bộ test tự động (15 bài):
dotnet run --project TestRunner

# 2. Tự biên dịch và so SHA-256 với bản phát hành:
dotnet publish -c Release -r win-x64 --self-contained true \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:EnableCompressionInSingleFile=true -p:PublishReadyToRun=true
Get-FileHash .\bin\Release\net8.0-windows\win-x64\publish\MacroCleanerNG.exe
```

Hash trùng = mã nguồn và file chạy khớp 100%, không có mã ẩn.

## 🏗️ Kiến trúc

- **.NET 8 self-contained** (WinForms, PerMonitorV2 DPI) — Win 10/11 x64 chạy ngay, không cần cài
- Phân tích VBA bằng **giải nén MS-OVBA thuần C#** — không dùng COM trừ khi chuyển định dạng cũ
  (ưu tiên LibreOffice headless cho `.doc/.xls/.ppt` legacy)
- ZIP bomb guards: entry ≤ 200MB, ≤ 5000 entries, chặn path traversal
- Log có cấu trúc xoay vòng 5MB × 3 bản tại `%AppData%\MacroCleanerNG\logs\`

## 📥 Tải về

Xem [Releases](../../releases) — kèm SHA-256 của từng file để đối chiếu.

## 🤝 Đóng góp / Rà soát bảo mật

Tool có quyền hạn cao (sửa/xóa file, kill tiến trình, ghi Registry) nên **rất mong** được rà soát:
mở Issue cho báo lỗi, Pull Request cho bản sửa. Đọc `PRIVACY.txt` để hiểu phạm vi quyền hạn.

---

*Design by TrumSo - 0377393907 — biên soạn cùng AI, mã nguồn mở MIT*
