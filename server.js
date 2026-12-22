const express = require('express');
const path = require('path');
const multer = require('multer');
const fs = require('fs');
const { Telegraf, Markup } = require('telegraf');

const app = express();
const upload = multer({ storage: multer.memoryStorage() });

// ====== CẤU HÌNH TOKEN & ID NHÓM ======
const BOT_TOKEN = '8958174441:AAGSgYkIsbVRPXxaRdYt9ZJWZyWz9HcZIR0'; // Bot chính
const SOURCE_GROUP_ID = -1004416347276;   // Nhóm NHẬN HỒ SƠ CHỜ DUYỆT (Admin duyệt)
const APPROVED_GROUP_ID = -1004317187537; // Nhóm LƯU TRỮ HỒ SƠ SAU KHI ĐÃ DUYỆT
// ======================================

const bot = new Telegraf(BOT_TOKEN);

// ==========================================
// CƠ CHẾ LƯU ID ẢNH VÀO FILE JSON ĐỂ KHÔNG BỊ MẤT KHI RESET
// ==========================================
const dbPath = path.join(__dirname, 'data_hoso.json');

// Khởi tạo file nếu chưa tồn tại
if (!fs.existsSync(dbPath)) {
  fs.writeFileSync(dbPath, JSON.stringify({}));
}

function saveReviewData(id, data) {
  try {
    const db = JSON.parse(fs.readFileSync(dbPath, 'utf8'));
    db[id] = data;
    fs.writeFileSync(dbPath, JSON.stringify(db, null, 2));
  } catch (e) { console.error("Lỗi ghi file:", e); }
}

function getReviewData(id) {
  try {
    const db = JSON.parse(fs.readFileSync(dbPath, 'utf8'));
    return db[id];
  } catch (e) { return null; }
}

function deleteReviewData(id) {
  try {
    const db = JSON.parse(fs.readFileSync(dbPath, 'utf8'));
    delete db[id];
    fs.writeFileSync(dbPath, JSON.stringify(db, null, 2));
  } catch (e) { console.error("Lỗi xóa file:", e); }
}
// ==========================================

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// API Nhận hồ sơ từ trang Web gửi lên
app.post('/api/submit-form', upload.fields([
  { name: 'cccd_front', maxCount: 1 },
  { name: 'cccd_back', maxCount: 1 },
  { name: 'portrait', maxCount: 1 }
]), async (req, res) => {
  try {
    const data = req.body;
    const files = req.files || {};

    let message = 
`📋 THÔNG TIN KHÁCH HÀNG ĐĂNG KÝ HỖ TRỢ TÀI CHÍNH
🏪 Tên cửa hàng: ${data.store_name || ''}
👤 Họ và tên khách: ${data.fullname || ''}
📍 Địa chỉ hiện tại: ${data.address || ''}
📞 Số điện thoại: ${data.phone || ''}
📘 Link Facebook: ${data.fb_kh || ''}
💬 Số Zalo: ${data.zalo_phone || ''}
💼 Nghề nghiệp: ${data.job || ''}
🏢 Nơi làm việc: ${data.workplace || ''}
💰 Thu nhập/tháng: ${data.income || ''}
👨‍👩‍👧 Người tham chiếu 1:
Họ tên: ${data.ref1_name || ''}
Quan hệ: ${data.ref1_rel || ''}
SĐT: ${data.ref1_phone || ''}
👨‍👩‍‍👧 Người tham chiếu 2:
Họ tên: ${data.ref2_name || ''}
Quan hệ: ${data.ref2_rel || ''}
SĐT: ${data.ref2_phone || ''}
📱 Dòng máy: ${data.device_type || ''}
🎨 Màu sắc: ${data.device_color || ''}
💾 Bộ nhớ: ${data.device_storage || ''}
🔢 IMEI: ${data.imei || ''}
💵 Giá máy: ${data.device_value || ''}
💳 Khách trả trước: ${data.prepaid_amount || ''}
💰 Số tiền cần hỗ trợ: ${data.loan_amount || ''}
📆 Kỳ hạn trả góp: ${data.loan_term ? data.loan_term + ' tháng' : ''}
💸 Số tiền đóng hàng tháng: ${data.monthly_payment || ''}`;

    if (data.category === 'Vay Tiêu Dùng' && data.vtd_type === 'icloud') {
      message += `\n\n📌 Thông tin thêm (Vay iCloud):\nMáy chủ: ${data.server || ''}\nCTV: ${data.ctv || ''}\nNhân viên cài: ${data.install_staff || ''}`;
    }

    // 1. Gửi tin nhắn văn bản với nút Duyệt / Không Duyệt
    const sentMsg = await bot.telegram.sendMessage(SOURCE_GROUP_ID, message, {
      ...Markup.inlineKeyboard([
        [Markup.button.callback('✅ Duyệt hồ sơ', `btnapprove_dummy`)],
        [Markup.button.callback('❌ Không duyệt', `btnreject_dummy`)],
      ])
    });

    const rootMsgId = sentMsg.message_id;

    // Cập nhật lại nút bấm chứa rootMsgId thực tế
    await bot.telegram.editMessageReplyMarkup(SOURCE_GROUP_ID, rootMsgId, undefined, Markup.inlineKeyboard([
      [Markup.button.callback('✅ Duyệt hồ sơ', `btnapprove_${rootMsgId}`)],
      [Markup.button.callback('❌ Không duyệt', `btnreject_${rootMsgId}`)],
    ]).reply_markup);

    // Mảng chứa ID của các ảnh để forward sau này
    const photoMsgIds = [];

    // 2. Gửi các ảnh đính kèm (nếu có) lên nhóm duyệt và lưu lại ID
    const sendPhotoField = async (fileArr, caption) => {
      if (fileArr && fileArr[0]) {
        const photoMsg = await bot.telegram.sendPhoto(SOURCE_GROUP_ID, {
          source: fileArr[0].buffer,
          filename: 'image.jpg'
        }, { caption });
        photoMsgIds.push(photoMsg.message_id); 
      }
    };

    await sendPhotoField(files.cccd_front, `🪪 CCCD Trước - ${data.fullname}`);
    await sendPhotoField(files.cccd_back, `🪪 CCCD Sau - ${data.fullname}`);
    await sendPhotoField(files.portrait, `👤 Chân Dung - ${data.fullname}`);

    // Đưa danh sách ID ảnh lưu thẳng vào ổ cứng (JSON)
    saveReviewData(rootMsgId, { 
      sourceMessageId: rootMsgId,
      photoIds: photoMsgIds 
    });

    res.json({ success: true, message: 'Gửi hồ sơ thành công!' });
  } catch (error) {
    console.error('Lỗi xử lý gửi form:', error.message);
    res.status(500).json({ success: false, message: error.message });
  }
});

// ==========================================
// XỬ LÝ SỰ KIỆN NÚT BẤM TELEGRAM
// ==========================================

// Bấm nút ✅ Duyệt hồ sơ
bot.action(/btnapprove_(\d+)/, async (ctx) => {
  const sourceMessageId = Number(ctx.match[1]);
  const reviewData = getReviewData(sourceMessageId); // Đọc từ file JSON

  try {
    // Forward tin nhắn Text sang nhóm đã duyệt
    await bot.telegram.forwardMessage(APPROVED_GROUP_ID, SOURCE_GROUP_ID, sourceMessageId);

    // Forward các hình ảnh đi kèm
    if (reviewData && reviewData.photoIds) {
      for (const photoId of reviewData.photoIds) {
        try {
          await bot.telegram.forwardMessage(APPROVED_GROUP_ID, SOURCE_GROUP_ID, photoId);
          // Xóa ảnh ở nhóm chờ duyệt cho sạch
          await ctx.telegram.deleteMessage(SOURCE_GROUP_ID, photoId).catch(() => {});
        } catch (photoErr) {
          console.error(`Lỗi chuyển ảnh ID ${photoId}:`, photoErr.message);
        }
      }
    }

    // Đổi text thành Đã duyệt (Mất nút bấm)
    await ctx.editMessageText('✅ Đã DUYỆT hồ sơ và chuyển thành công.');
    await ctx.answerCbQuery('Hồ sơ đã được duyệt!');
    deleteReviewData(sourceMessageId); // Xóa khỏi bộ nhớ sau khi xử lý xong
  } catch (err) {
    console.error('Lỗi duyệt hồ sơ:', err.message);
    await ctx.answerCbQuery('Có lỗi xảy ra khi chuyển hồ sơ!');
  }
});

// Bấm nút ❌ Không duyệt
bot.action(/btnreject_(\d+)/, async (ctx) => {
  const sourceMessageId = Number(ctx.match[1]);
  const reviewData = getReviewData(sourceMessageId);

  try {
    // Xóa các bức ảnh trong nhóm chờ duyệt
    if (reviewData && reviewData.photoIds) {
      for (const photoId of reviewData.photoIds) {
        await ctx.telegram.deleteMessage(SOURCE_GROUP_ID, photoId).catch(() => {});
      }
    }

    // Đổi text thành Không duyệt (Mất nút bấm)
    await ctx.editMessageText('❌ Đã KHÔNG DUYỆT (từ chối) hồ sơ.');
    await ctx.answerCbQuery('Đã từ chối hồ sơ!');
    deleteReviewData(sourceMessageId);
  } catch (err) {
    console.error('Lỗi từ chối:', err.message);
    await ctx.answerCbQuery('Có lỗi xảy ra!');
  }
});

// Chức năng sửa text hồ sơ bằng cách Reply tin nhắn của Bot
bot.on('text', async (ctx) => {
  if (ctx.message.chat.id === SOURCE_GROUP_ID && ctx.message.reply_to_message) {
    const repliedMsg = ctx.message.reply_to_message;
    
    if (repliedMsg.from.id === ctx.botInfo.id && repliedMsg.reply_markup) {
      try {
        await ctx.telegram.editMessageText(
          ctx.message.chat.id,
          repliedMsg.message_id,
          undefined,
          ctx.message.text,
          { reply_markup: repliedMsg.reply_markup } 
        );
        await ctx.deleteMessage(ctx.message.message_id).catch(() => {});
      } catch (err) {
        console.error('Lỗi khi cập nhật hồ sơ:', err.message);
      }
    }
  }
});

bot.launch();

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🚀 Hệ thống Backend và Bot đang chạy tại: http://localhost:${PORT}`);
});

process.once('SIGINT', () => bot.stop('SIGINT'));
process.once('SIGTERM', () => bot.stop('SIGTERM'));