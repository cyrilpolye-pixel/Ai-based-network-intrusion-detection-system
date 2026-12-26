const mongoose = require("mongoose");
const CONFIG = require("../../../phase2/config.json");
const ML_CFG = CONFIG.ml_and_confidence;

const settingSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
    },
    autoBlock: {
      type: Boolean,
      default: true,
    },
    emailAlerts: {
      type: Boolean,
      default: true,
    },
    desktopAlerts: {
      type: Boolean,
      default: false,
    },
    packetCapture: {
      type: Boolean,
      default: true,
    },
    aiThreshold: {
      type: Number,
      default: ML_CFG.ai_threshold_percent_ui,
      min: ML_CFG.ai_threshold_min_percent,
      max: ML_CFG.ai_threshold_max_percent_backend,
    },
    logRetention: {
      type: Number,
      default: ML_CFG.log_retention_days,
      min: ML_CFG.log_retention_min_days,
      max: ML_CFG.log_retention_max_days,
    },
    blockedIPs: [
      {
        ip: { type: String, required: true },
        reason: { type: String, default: "Hostile intrusion activity detected" },
        blockedAt: { type: Date, default: Date.now },
      },
    ],
  },
  {
    timestamps: true,
  }
);

module.exports = mongoose.model("Setting", settingSchema);
