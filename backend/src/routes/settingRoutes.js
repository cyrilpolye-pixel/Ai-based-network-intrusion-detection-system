const express = require("express");
const router = express.Router();

const { protect } = require("../middleware/authMiddleware");
const {
  getSettings,
  updateSettings,
  blockIP,
  unblockIP,
  clearDatabase,
} = require("../controllers/settingController");

router.get("/", protect, getSettings);
router.put("/", protect, updateSettings);
router.post("/block-ip", protect, blockIP);
router.post("/unblock-ip", protect, unblockIP);
router.delete("/clear-database", protect, clearDatabase);

module.exports = router;
