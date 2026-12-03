# Hướng dẫn quay video demo (tối đa 8 phút)

Theo mục **D. Demonstration video** trong đề, video phải có đủ 7 phần:

| # | Yêu cầu của đề | Phần trong kịch bản | Thời lượng |
|---|---|---|---|
| 1 | Group and system introduction | Phần 1 | 0:00 – 0:45 |
| 2 | Authentication demonstration | Phần 2 | 0:45 – 2:00 |
| 3 | One authorized operation | Phần 3 | 2:00 – 2:40 |
| 4 | Three unauthorized operations | Phần 4 | 2:40 – 4:40 |
| 5 | One SQL injection or input-validation test | Phần 5 | 4:40 – 5:30 |
| 6 | Audit-log inspection | Phần 6 | 5:30 – 6:40 |
| 7 | Brief contribution statement from each member | Phần 7 | 6:40 – 7:45 |

Tổng cộng khoảng 7 phút 45 giây, còn dư 15 giây. **Không được quá 8 phút.**

---

## 0. Chuẩn bị trước khi quay

### 0.1 Reset dữ liệu
Reset để audit log trống và điểm số trở về dữ liệu gốc. Khi đó trong video chỉ thấy các sự kiện do chính buổi demo tạo ra.

```bash
cd <thư mục project>
npm run setup-db      # tạo lại database unirecords từ đầu
npm start             # http://127.0.0.1:5000
```

Để cửa sổ terminal đang chạy `npm start` ở đó, nhưng không cần quay nó.

### 0.2 Trình duyệt
- Dùng **Chrome hoặc Chromium**, phóng to **125%** cho dễ đọc khi quay.
- Mở sẵn 1 tab `http://127.0.0.1:5000/login`.
- Mỗi lần đổi người dùng thì bấm **Log out** rồi đăng nhập lại. Không cần nhiều trình duyệt.
- Mở sẵn **DevTools (F12)** và tập trước thao tác ở 2 tab:
  - **Application → Cookies → http://127.0.0.1:5000**, dùng cho phần 2
  - **Elements**, dùng cho phần 4

### 0.3 Tài khoản và dữ liệu dùng trong demo

| Username | Mật khẩu | Vai trò |
|---|---|---|
| `sv001` | `Student#Demo2026` | Sinh viên SV001 (id = 1) |
| `sv004` | `Student#Demo2026` | Sinh viên **bị khóa** (disabled) |
| `lec.nguyen` | `Lecturer#Demo2026` | Giảng viên IS301 (course 1) và SE202 (course 3), **không** dạy DB201 (course 2) |
| `registrar` | `Registrar#Demo2026` | Phòng đào tạo |
| `auditor` | `Auditor#Demo2026` | Kiểm toán viên |
| `admin` | `Admin#Demo2026` | Quản trị hệ thống |

Các ID sẽ dùng: SV002 có id = 2. Môn DB201 có id = 2. Enrollment SV003-DB201 có id = **5**, điểm hiện tại là **9.00**.

### 0.4 Phần mềm quay
OBS Studio (miễn phí), độ phân giải 1920×1080, có thu micro. Mỗi thành viên nói phần mình phụ trách theo cột "Người nói".

> **Mẹo:** đừng gõ sai mật khẩu của cùng một tài khoản quá 4 lần trong lúc tập. Lần sai thứ 5 sẽ khóa tài khoản đó 15 phút. Nếu lỡ bị khóa, chạy lại `npm run setup-db`.

---

## Phần 1. Giới thiệu nhóm và hệ thống (0:00 – 0:45) | Người nói: **A**

**Màn hình:** trang 1 của `report.pdf` (trang bìa), sau đó trang ma trận phân quyền (mục 3).

**Lời thoại gợi ý:**
> "Xin chào thầy/cô, nhóm [GroupID] gồm [A], [B], [C]. Đề tài của nhóm là bảo mật kiểm soát truy cập cho University Records System. Hệ thống lưu tài khoản, hồ sơ sinh viên, môn học, đăng ký học phần, điểm và nhật ký kiểm toán.
> Hệ thống có 5 vai trò: Student, Lecturer, Registrar, Security Auditor và System Administrator. Chính sách là **mặc định từ chối** (default deny), và mọi quyền đều được kiểm tra ở **phía server**.
> Công nghệ nhóm dùng là Node.js, Express và PostgreSQL. Mật khẩu được băm bằng Argon2id, và ứng dụng kết nối database bằng một tài khoản chỉ có đúng những quyền cần thiết."

---

## Phần 2. Demo xác thực (0:45 – 2:00) | Người nói: **B**

| Bước | Thao tác | Kết quả cần chỉ vào |
|---|---|---|
| 2.1 | Đăng nhập `sv001` với mật khẩu sai, ví dụ `abc123` | Thông báo **"Invalid username or password."** |
| 2.2 | Đăng nhập `ghost` (user không tồn tại) với mật khẩu bất kỳ | **Đúng thông báo đó**, nên kẻ tấn công không biết username nào có tồn tại |
| 2.3 | Đăng nhập `sv004` với **mật khẩu đúng** `Student#Demo2026` | Vẫn là thông báo chung, vì tài khoản bị khóa nên bị từ chối |
| 2.4 | Đăng nhập `sv001` / `Student#Demo2026` | Vào được trang "Welcome, Nguyen Van An" |
| 2.5 | DevTools → Application → Cookies → chọn `uni_session` | Chỉ vào cột **HttpOnly ✓** và **SameSite = Strict**. **Copy giá trị cookie** (double-click ô Value → Ctrl+C) |
| 2.6 | Bấm **Log out** | Quay về trang login |
| 2.7 | Trong tab Cookies, thêm lại cookie `uni_session` và dán giá trị cũ vào. Sau đó mở `http://127.0.0.1:5000/students/1` | Bị **chuyển về trang login**. Session cũ đã bị hủy ở server nên dùng lại cookie cũ không có tác dụng |

**Lời thoại gợi ý:**
> "Mọi lỗi đăng nhập đều trả về cùng một thông báo, nên không lộ username nào tồn tại. Tài khoản bị disable thì bị từ chối dù nhập đúng mật khẩu. Cookie phiên có cờ HttpOnly, nên JavaScript không đọc được, và có SameSite=Strict để chống CSRF. Khi logout, session bị thu hồi trong database, nên dù kẻ tấn công giữ lại cookie cũ cũng không dùng được."

> Nếu thiếu thời gian, có thể bỏ bước 2.7. Test tự động T04 đã chứng minh điều này.

---

## Phần 3. Một thao tác được phép (2:00 – 2:40) | Người nói: **B**

| Bước | Thao tác | Kết quả |
|---|---|---|
| 3.1 | Đăng nhập `lec.nguyen` / `Lecturer#Demo2026` | Menu chỉ có "Courses" |
| 3.2 | Vào **Courses**, chọn **Roster** của IS301 | Thấy danh sách SV001, SV002, SV005 và điểm |
| 3.3 | Ở dòng **SV002**, đổi điểm từ 6.50 thành **7.75**, bấm **Save** | Hiện "Grade saved." và điểm SV002 thành **7.75** |

**Lời thoại:**
> "Giảng viên lec.nguyen được phân công dạy IS301, nên được xem danh sách lớp và sửa điểm của lớp này. Lần sửa điểm này được ghi vào audit log kèm điểm cũ và điểm mới."

**Giữ nguyên phiên đăng nhập `lec.nguyen`** để làm tiếp phần 4.1.

---

## Phần 4. Ba thao tác KHÔNG được phép (2:40 – 4:40) | Người nói: **B** (4.1), **C** (4.2, 4.3)

### 4.1 Giảng viên sửa điểm môn mình không dạy (giả mạo request)

Hiện đang đăng nhập `lec.nguyen`, ở trang roster IS301.

1. Mở DevTools → **Elements**. Bấm chuột phải vào ô nhập điểm của dòng SV002 → **Inspect**.
2. Trong thẻ `<form ...>` ngay phía trên, sửa:
   - `action="/courses/1/grades"` thành `action="/courses/2/grades"` (DB201, môn lec.nguyen **không dạy**)
3. Trong thẻ `<input type="hidden" name="enrollment_id" value="3">`, sửa `value="3"` thành `value="5"` (SV003 trong DB201).
4. Trên trang, nhập điểm **2** vào ô đó và bấm **Save**.

**Kết quả:** trang **403 – Forbidden**, "The attempt has been recorded."

> "Giao diện không có nút sửa điểm DB201 cho lec.nguyen, nhưng **ẩn nút không phải là kiểm soát truy cập**. Nhóm sửa trực tiếp request bằng DevTools, và server vẫn kiểm tra rằng giảng viên này không được phân công môn DB201, nên từ chối."

### 4.2 Sinh viên xem điểm của người khác (IDOR)

1. **Log out**, rồi đăng nhập `sv001`.
2. Bấm **My record**. URL lúc này là `/students/1`. Bấm **View grades**, URL là `/students/1/grades`.
3. Sửa URL thành **`/students/2/grades`** rồi bấm Enter.

**Kết quả:** **403 – Forbidden**, không lộ bất kỳ thông tin nào của SV002.

> "Sinh viên chỉ được xem hồ sơ của chính mình. Server so khớp bản ghi với chủ sở hữu, nên đổi ID trên URL cũng không xem được dữ liệu của người khác."

### 4.3 Quản trị viên xem điểm (không tự động có quyền học vụ)

1. **Log out**, rồi đăng nhập `admin` / `Admin#Demo2026`.
2. Menu chỉ có **Access control** và **Users & roles**.
3. Gõ URL **`/students/1/grades`**.

**Kết quả:** **403 – Forbidden**.

> "Quản trị viên chỉ quản lý tài khoản và vai trò. Đề yêu cầu admin không được tự động xem điểm, và hệ thống chặn đúng như vậy."

*(Phần thêm nếu còn thời gian: vào **Users & roles**, ở dòng `lec.tran` chọn REGISTRAR rồi bấm **Assign**. Kết quả là 403, vì luật tách biệt nhiệm vụ (SoD) cấm một người vừa là Lecturer vừa là Registrar.)*

---

## Phần 5. SQL injection và kiểm tra đầu vào (4:40 – 5:30) | Người nói: **C**

| Bước | Thao tác | Kết quả |
|---|---|---|
| 5.1 | **Log out**. Ở trang login, nhập Username `admin' OR '1'='1' --` và Password `x' OR '1'='1` | Thông báo chung "Invalid username or password.", **không** đăng nhập được và **không** có lỗi SQL nào |
| 5.2 | Đăng nhập `registrar`, bấm **Students**, gõ vào ô tìm kiếm: `' OR 1=1; DROP TABLE students; --` rồi bấm **Search** | "No matching students.", không có lỗi |
| 5.3 | Xóa ô tìm kiếm, bấm **Search** lần nữa | Danh sách 5 sinh viên vẫn còn nguyên, bảng **không** bị xóa |

**Lời thoại:**
> "Mọi câu SQL đều dùng tham số ràng buộc ($1, $2), nên chuỗi tấn công chỉ được coi là dữ liệu, không bao giờ được chạy như lệnh SQL. Thêm vào đó, tài khoản database của ứng dụng không có quyền DROP TABLE."

*(Phần thêm cho input validation, nếu còn thời gian: đăng nhập `lec.nguyen`, nhập điểm **11** rồi Save. Kết quả là 400 "Score must be a number between 0 and 10".)*

---

## Phần 6. Kiểm tra audit log (5:30 – 6:40) | Người nói: **C**

1. **Log out**, rồi đăng nhập `auditor` / `Auditor#Demo2026`.
2. Bấm **Audit log**. Chỉ vào các cột Timestamp, Actor, Event, Target, Result và Details.
3. Ở ô Result, chọn **DENIED**, tick **verify hash chain**, rồi bấm **Filter**.
4. Chỉ vào từng dòng tương ứng với các thao tác vừa làm:

   | Event | Actor | Details | Ứng với |
   |---|---|---|---|
   | `GRADE_MODIFY_DENIED` | lec.nguyen | `reason=course_not_assigned` | Phần 4.1 |
   | `RECORD_ACCESS_DENIED` | sv001 | target `student:2/grades` | Phần 4.2 |
   | `RECORD_ACCESS_DENIED` | admin | target `student:1/grades` | Phần 4.3 |

5. Chỉ vào dòng xanh **"Hash chain intact: N entries verified."**
6. Bỏ lọc, chọn Result = All, bấm Filter. Chỉ thêm các dòng `LOGIN_FAILURE` (reason unknown_user, account_disabled), `LOGIN_SUCCESS`, `LOGOUT`, `GRADE_UPDATE` (old_score 6.50 → new_score 7.75).

**Lời thoại:**
> "Mọi sự kiện quan trọng đều được ghi lại: đăng nhập thành công và thất bại, đăng xuất, sửa điểm, và mọi thao tác bị từ chối. Log không bao giờ chứa mật khẩu hay token. Auditor chỉ được đọc. Tài khoản database của ứng dụng chỉ có quyền INSERT và SELECT trên bảng log, và trigger chặn UPDATE/DELETE với mọi tài khoản. Mỗi dòng log còn được nối với dòng trước bằng hash SHA-256, nên nếu ai sửa log thì kiểm tra chuỗi hash sẽ phát hiện ra."

*(Phần thêm, khoảng 15 giây: mở terminal và chạy `npm test`. Màn hình hiện **35 passing**, tức là 20 test bắt buộc và 15 test nhóm tự thêm đều đạt.)*

---

## Phần 7. Phát biểu đóng góp của từng thành viên (6:40 – 7:45) | **A, B, C**, mỗi người khoảng 20 giây

Mỗi người bật camera hoặc chỉ nói, theo mẫu:

> **A:** "Em là [tên], phụ trách mô hình mối đe dọa và thiết kế kiểm soát truy cập. Em xác định tài sản, ranh giới tin cậy và 12 mối đe dọa, thiết kế ma trận phân quyền và các luật tách biệt nhiệm vụ. Khó khăn em gặp là [...] và em đã giải quyết bằng [...]."
>
> **B:** "Em là [tên], phụ trách xác thực, phân quyền và cài đặt ứng dụng: đăng nhập Argon2id, session phía server, CSRF, middleware phân quyền và kiểm tra theo từng bản ghi. [...]"
>
> **C:** "Em là [tên], phụ trách bảo mật database, kiểm thử và audit log: tài khoản DB ít quyền nhất, audit log chỉ ghi thêm có chuỗi hash, và 35 test tự động. [...]"

Kết thúc video bằng câu: *"Cảm ơn thầy/cô đã theo dõi."*

---

## Sau khi quay

1. Kiểm tra lại độ dài video **≤ 8:00**.
2. Upload lên YouTube (chế độ *Unlisted*) hoặc Google Drive (quyền *Anyone with the link can view*).
3. Dán link vào `demo-video-link.txt`.
4. Mở thử link trong cửa sổ ẩn danh để chắc chắn giảng viên xem được.

## Xử lý sự cố khi quay

| Hiện tượng | Cách xử lý |
|---|---|
| Đăng nhập đúng mật khẩu mà vẫn báo lỗi | Có thể tài khoản đã bị khóa do sai mật khẩu 5 lần. Chạy `npm run setup-db` (tắt `npm start` trước rồi chạy lại sau) |
| Trang báo "400 Invalid or missing CSRF token" | Trang đã mở quá lâu hoặc vừa đăng nhập lại ở tab khác. Tải lại trang (F5) rồi thao tác lại |
| Bị đá ra trang login giữa chừng | Session hết hạn sau 30 phút không thao tác. Đăng nhập lại |
| Audit log có quá nhiều dòng do lúc tập | Chạy `npm run setup-db` trước khi quay thật |
