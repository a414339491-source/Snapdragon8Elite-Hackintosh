// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host unit tests for AWDL Phase 2B HWDP dual-peer (Anchor BSS + TDLS) NATIVE_WIFI lifecycle (WifiAwdlEngine.h):
//   1. Full WCN7860 vdev_start_delay dual-peer bringup (ch 149 -> 5775 MHz, ch 44 -> 5210 MHz):
//        VDEV_CREATE -> settle -> TX/RX_NATIVE_WIFI -> NSS -> PS params + PS_OFF -> ROAM_OFF -> BMISS_MAX ->
//        ANCHOR_PEER_CREATE(kPianoAwdlBssid) -> wait PEER_MAP -> VDEV_START -> wait START_RESP -> VDEV_UP ->
//        TDLS_PEER_CREATE(peerMac) -> wait PEER_MAP -> DEFAULT_ROUTING -> 17x REO_SETUP -> PEER_ASSOC -> wait CONF -> AUTHORIZE -> ACTIVE
//   2. Pitfall 2 guard: shouldAdvertiseVht80() true ONLY while kActive && activeBwMhz >= 80
//   3. radioReady==false & staBusy==true strictly defer vdev 3 creation
//   4. Strict dual-peer teardown barrier order:
//        DrainTx (inFlightTcl==0) -> ReoLocal -> VDEV_DOWN -> PEER_DELETE(data) -> WaitPeerDel ->
//        PEER_DELETE(anchor) -> WaitAnchorDel -> VDEV_STOP -> WaitStopped -> VDEV_DELETE -> WaitVdevDel -> Idle
//   5. Symmetric staPsSuspendCount == staPsRestoreCount across 5 S2Idle / peer-loss cycles
#include "WifiAwdlEngine.h"
#include <cstdio>
#include <cstring>
#include <vector>

using namespace pianowifi;
using namespace pianowifi::awdl;

static int gChecks = 0;
static int gFailures = 0;

#define CHECK(expr)                                                                       \
  do {                                                                                    \
    ++gChecks;                                                                            \
    if (!(expr)) {                                                                        \
      ++gFailures;                                                                        \
      std::printf("awdl_hwdp_lifecycle_host FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr);\
    }                                                                                     \
  } while (0)

static const uint8_t kSelfMac[6] = {0x02u, 0xaau, 0xbbu, 0xccu, 0xddu, 0x01u};
static const uint8_t kPeerMac[6] = {0x02u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u};

static uint32_t driveBringup(AwdlHwdpEngine &eng, uint32_t freqMhz, uint64_t &nowMs,
                             std::vector<HwdpOp> &opsOut)
{
  uint8_t wmiBuf[2048];
  uint32_t builtCount = 0u;
  for (int iter = 0; iter < 100 && !eng.isActive(); ++iter) {
    AwdlHwdpEngine::StepContext ctx;
    ctx.wantActive = true;
    ctx.radioReady = true;
    ctx.peerMapped = (eng.state == HwdpState::kWaitAnchorMap || eng.state == HwdpState::kWaitPeerMap);
    ctx.peerMac = kPeerMac;
    ctx.peerSupportsVht80 = true;
    ctx.peerNss = 2u;
    ctx.targetFreqMhz = freqMhz;
    ctx.nowMs = nowMs;

    CHECK(!eng.shouldAdvertiseVht80());  // Pitfall 2: never advertise before kActive
    const HwdpOp op = eng.step(ctx);
    if (op != HwdpOp::kNone) {
      opsOut.push_back(op);
      WmiWriter w;
      const uint32_t wn = eng.buildWmi(op, w, wmiBuf, sizeof(wmiBuf), kWmiPdevIdSoc, 2u, 0x20000000ull);
      CHECK(wn > 0u);
      ++builtCount;
      eng.onOpDone(op, true, nowMs);
    } else if (eng.state == HwdpState::kWaitStartResp) {
      CHECK(eng.onVdevStartResp(kAwdlHwdpVdevId, kWmiVdevStartOk, nowMs));
    } else if (eng.state == HwdpState::kWaitAnchorAssocConf || eng.state == HwdpState::kWaitPeerAssocConf) {
      CHECK(eng.onPeerAssocConf(kAwdlHwdpVdevId, nowMs));
    }
    nowMs += 10u;
  }
  return builtCount;
}

static void driveTeardown(AwdlHwdpEngine &eng, uint64_t &nowMs, bool simulateInFlightTx,
                          std::vector<HwdpOp> &opsOut)
{
  uint8_t wmiBuf[2048];
  uint32_t inFlight = simulateInFlightTx ? 3u : 0u;
  for (int iter = 0; iter < 80 && !eng.isIdle(); ++iter) {
    AwdlHwdpEngine::StepContext ctx;
    ctx.wantActive = false;
    ctx.urgentStop = true;
    ctx.inFlightTcl = inFlight;
    ctx.nowMs = nowMs;

    const HwdpOp op = eng.step(ctx);
    if (inFlight > 0u) {
      CHECK(eng.state == HwdpState::kTeardownDrainTx);
      CHECK(op == HwdpOp::kNone);
      --inFlight;
      nowMs += 2u;
      continue;
    }
    if (op != HwdpOp::kNone) {
      opsOut.push_back(op);
      if (op != HwdpOp::kTeardownReoLocal) {
        WmiWriter w;
        const uint32_t wn = eng.buildWmi(op, w, wmiBuf, sizeof(wmiBuf), kWmiPdevIdSoc, 2u, 0u);
        CHECK(wn > 0u);
      }
      eng.onOpDone(op, true, nowMs);
    } else if (eng.state == HwdpState::kTeardownWaitPeerDel || eng.state == HwdpState::kTeardownWaitAnchorDel) {
      CHECK(eng.onPeerDeleteResp(kAwdlHwdpVdevId, nowMs));
    } else if (eng.state == HwdpState::kTeardownWaitStopped) {
      CHECK(eng.onVdevStopped(kAwdlHwdpVdevId, nowMs));
    } else if (eng.state == HwdpState::kTeardownWaitVdevDel) {
      CHECK(eng.onVdevDeleteResp(kAwdlHwdpVdevId, nowMs));
    }
    nowMs += 5u;
  }
}

static void testBringupAndStrictTeardownOrder()
{
  CHECK(awdlVht80CenterFreq(5745u, 80u) == 5775u);
  CHECK(awdlVht80CenterFreq(5220u, 80u) == 5210u);
  CHECK(awdlVht80CenterFreq(5745u, 20u) == 5745u);

  AwdlHwdpEngine eng;
  eng.reset();
  std::memcpy(eng.selfMac, kSelfMac, 6u);
  eng.enabled = true;
  eng.reqBwMhz = 80u;

  uint64_t nowMs = 1000u;

  // staBusy deferral
  {
    AwdlHwdpEngine::StepContext ctx;
    ctx.wantActive = true;
    ctx.staBusy = true;
    ctx.peerMac = kPeerMac;
    ctx.targetFreqMhz = 5745u;
    ctx.nowMs = nowMs;
    CHECK(eng.step(ctx) == HwdpOp::kNone);
    CHECK(eng.isIdle());
    CHECK(!eng.staPsSuspended);
  }

  // radioReady==false deferral
  {
    AwdlHwdpEngine::StepContext ctx;
    ctx.wantActive = true;
    ctx.radioReady = false;
    ctx.peerMac = kPeerMac;
    ctx.targetFreqMhz = 5745u;
    ctx.nowMs = nowMs;
    CHECK(eng.step(ctx) == HwdpOp::kNone);
    CHECK(eng.isIdle());
    CHECK(!eng.staPsSuspended);
  }

  // Full dual-peer NATIVE_WIFI bringup on ch 149 (5745 MHz -> center 5775 MHz)
  std::vector<HwdpOp> upOps;
  const uint32_t nBuilt = driveBringup(eng, 5745u, nowMs, upOps);
  CHECK(eng.isActive());
  CHECK(nBuilt == 30u + kStaTids);  // 22 base + BA_MODE(Auto) + 4 VDEV tuning + 3 PEER VHT80 tuning + 17 TID REO = 47 WMI cmds (no AMPDU_PER_AC/PEER_AMPDU)
  CHECK(eng.activeFreqMhz == 5745u && eng.activeCenterFreqMhz == 5775u && eng.activeBwMhz == 80u);
  CHECK(eng.beaconIntervalTu() == 100u);
  CHECK(eng.shouldAdvertiseVht80());
  CHECK(eng.isPeerReady(kPeerMac));
  CHECK(eng.staPsSuspended && eng.staPsSuspendCount == 1u && eng.staPsRestoreCount == 0u);

  // Verify BA_MODE builds kWmiBaModeAuto (0) and AggrTrigEventEnable builds 0 (matching WifiSta.h)
  {
    WmiWriter w;
    uint8_t wb[128] = {};
    const uint32_t baLen = eng.buildWmi(HwdpOp::kSendSetBaMode, w, wb, sizeof(wb), kWmiPdevIdSoc, 2u, 0u);
    CHECK(baLen > 0u);
    uint32_t sz = 0u;
    const uint8_t *tlv = wmiFind(wb + 4u, baLen - 4u, kWmiTagVdevSetParamCmd, &sz);
    CHECK(tlv && sz >= 12u && wmiGet(tlv, 0u) == kAwdlHwdpVdevId &&
          wmiGet(tlv, 1u) == kWmiVdevParamBaMode && wmiGet(tlv, 2u) == kWmiBaModeAuto);
    const uint32_t agLen = eng.buildWmi(HwdpOp::kSendSetSlotTime, w, wb, sizeof(wb), kWmiPdevIdSoc, 2u, 0u);
    CHECK(agLen > 0u);
    tlv = wmiFind(wb + 4u, agLen - 4u, kWmiTagVdevSetParamCmd, &sz);
    CHECK(tlv && sz >= 12u && wmiGet(tlv, 0u) == kAwdlHwdpVdevId &&
          wmiGet(tlv, 1u) == kWmiVdevParamAggrTrigEventEnable && wmiGet(tlv, 2u) == 0u);
  }

  // Verify exact dual-peer NATIVE_WIFI ordering (and ensure AMPDU_PER_AC / PEER_AMPDU are NEVER sent):
  //   PS_OFF -> BMISS(4x) -> BA_MODE -> VDEV_TUNING -> ANCHOR_CREATE -> ANCHOR_ROUTING -> VDEV_START -> VDEV_UP ->
  //   TDLS_CREATE -> ROUTING -> 17x REO -> ASSOC -> PEER_CHWIDTH -> AUTHORIZE
  int idxPs = -1, idxBmissEarly = -1, idxBaMode = -1, idxAnchor = -1, idxAnchorRoute = -1, idxStart = -1, idxUp = -1;
  int idxTdls = -1, idxRoute = -1, idxReoFirst = -1, idxReoLast = -1, idxAssoc = -1, idxPeerChw = -1, idxAuth = -1;
  bool sawBadAmpdu = false;
  int reoCount = 0;
  for (int i = 0; i < int(upOps.size()); ++i) {
    if (upOps[i] == HwdpOp::kSendSetPsOff) idxPs = i;
    if (upOps[i] == HwdpOp::kSendSetEarlyRxBmiss) idxBmissEarly = i;
    if (upOps[i] == HwdpOp::kSendSetBaMode) idxBaMode = i;
    if (upOps[i] == HwdpOp::kSendSetAmpduPerAc || upOps[i] == HwdpOp::kSendSetPeerAmpdu) sawBadAmpdu = true;
    if (upOps[i] == HwdpOp::kSendAnchorPeerCreate) idxAnchor = i;
    if (upOps[i] == HwdpOp::kSendAnchorRouting) idxAnchorRoute = i;
    if (upOps[i] == HwdpOp::kSendVdevStart) idxStart = i;
    if (upOps[i] == HwdpOp::kSendVdevUp) idxUp = i;
    if (upOps[i] == HwdpOp::kSendPeerCreateTdls) idxTdls = i;
    if (upOps[i] == HwdpOp::kSendPeerRouting) idxRoute = i;
    if (upOps[i] == HwdpOp::kSendSetupReo) {
      if (idxReoFirst < 0) idxReoFirst = i;
      idxReoLast = i;
      ++reoCount;
    }
    if (upOps[i] == HwdpOp::kSendPeerAssoc) idxAssoc = i;
    if (upOps[i] == HwdpOp::kSendSetPeerChwidth) idxPeerChw = i;
    if (upOps[i] == HwdpOp::kSendPeerAuthorize) idxAuth = i;
  }
  CHECK(!sawBadAmpdu);
  CHECK(reoCount == int(kStaTids));
  CHECK(idxPs >= 0 && idxBmissEarly > idxPs && idxBaMode > idxBmissEarly && idxAnchor > idxBaMode &&
        idxAnchorRoute > idxAnchor && idxStart > idxAnchorRoute && idxUp > idxStart && idxTdls > idxUp &&
        idxRoute > idxTdls && idxReoFirst > idxRoute && idxAssoc > idxReoLast && idxPeerChw > idxAssoc &&
        idxAuth > idxPeerChw);

  // Strict dual-peer teardown barrier order with active in-flight TCL frames
  std::vector<HwdpOp> downOps;
  driveTeardown(eng, nowMs, true, downOps);
  CHECK(eng.isIdle());
  CHECK(!eng.shouldAdvertiseVht80());
  CHECK(!eng.staPsSuspended && eng.staPsSuspendCount == 1u && eng.staPsRestoreCount == 1u);

  const std::vector<HwdpOp> expectedDown = {
      HwdpOp::kTeardownReoLocal,
      HwdpOp::kSendVdevDown,
      HwdpOp::kSendPeerDelete,
      HwdpOp::kSendAnchorDelete,
      HwdpOp::kSendVdevStop,
      HwdpOp::kSendVdevDelete,
  };
  CHECK(downOps == expectedDown);
}

static void testFiveSleepWakeCyclesAndCh44()
{
  AwdlHwdpEngine eng;
  eng.reset();
  std::memcpy(eng.selfMac, kSelfMac, 6u);
  eng.enabled = true;
  eng.reqBwMhz = 80u;

  uint64_t nowMs = 5000u;
  for (uint32_t cycle = 0u; cycle < 5u; ++cycle) {
    const uint32_t freq = (cycle % 2u == 0u) ? 5745u : 5220u;
    std::vector<HwdpOp> upOps;
    driveBringup(eng, freq, nowMs, upOps);
    CHECK(eng.isActive());
    CHECK(eng.activeCenterFreqMhz == ((freq == 5745u) ? 5775u : 5210u));
    CHECK(eng.staPsSuspended);

    std::vector<HwdpOp> downOps;
    driveTeardown(eng, nowMs, false, downOps);
    CHECK(eng.isIdle());
    CHECK(!eng.staPsSuspended);
    CHECK(eng.staPsSuspendCount == cycle + 1u);
    CHECK(eng.staPsRestoreCount == cycle + 1u);
  }
}

static void testInPlaceChannelSwitchToCh36()
{
  AwdlHwdpEngine eng;
  eng.reset();
  std::memcpy(eng.selfMac, kSelfMac, 6u);
  eng.enabled = true;
  eng.reqBwMhz = 80u;

  uint64_t nowMs = 10000u;
  std::vector<HwdpOp> upOps;
  driveBringup(eng, 5745u, nowMs, upOps);
  CHECK(eng.isActive() && eng.activeFreqMhz == 5745u && eng.activeCenterFreqMhz == 5775u && eng.activeBwMhz == 80u);

  // Switch from social ch 149 (5745) -> peer data ch 36 (5180, VHT80 center 5210) via safe Pitfall #1 full teardown
  // (PEER_DELETE -> ANCHOR_DELETE -> VDEV_STOP -> VDEV_DELETE) followed by fresh bringup (zero FW assert).
  nowMs += 600u;
  std::vector<HwdpOp> swOps;
  for (int guard = 0; guard < 120 && !eng.isIdle(); ++guard) {
    AwdlHwdpEngine::StepContext ctx;
    ctx.wantActive = true;
    ctx.peerMac = kPeerMac;
    ctx.targetFreqMhz = 5180u;
    ctx.nowMs = nowMs;
    const HwdpOp op = eng.step(ctx);
    if (op != HwdpOp::kNone) {
      swOps.push_back(op);
      eng.onOpDone(op, true, nowMs);
      if (op == HwdpOp::kSendPeerDelete || op == HwdpOp::kSendAnchorDelete) eng.onPeerDeleteResp(kAwdlHwdpVdevId, nowMs);
      if (op == HwdpOp::kSendVdevStop) eng.onVdevStopped(kAwdlHwdpVdevId, nowMs);
      if (op == HwdpOp::kSendVdevDelete) eng.onVdevDeleteResp(kAwdlHwdpVdevId, nowMs);
    }
    nowMs += 5u;
  }
  CHECK(eng.isIdle());
  CHECK(eng.chSwitches == 1u);
  const std::vector<HwdpOp> expectedSwDown = {
      HwdpOp::kTeardownReoLocal,
      HwdpOp::kSendVdevDown,
      HwdpOp::kSendPeerDelete,
      HwdpOp::kSendAnchorDelete,
      HwdpOp::kSendVdevStop,
      HwdpOp::kSendVdevDelete,
  };
  CHECK(swOps == expectedSwDown);

  std::vector<HwdpOp> up5180;
  driveBringup(eng, 5180u, nowMs, up5180);
  CHECK(eng.isActive());
  CHECK(eng.activeFreqMhz == 5180u && eng.activeCenterFreqMhz == 5210u && eng.activeBwMhz == 80u);
  CHECK(eng.chSwitches == 1u);

  std::vector<HwdpOp> downOps;
  driveTeardown(eng, nowMs, false, downOps);
  CHECK(eng.isIdle());
}

static void testBaDrainRetryPreservesAddbaRequest()
{
  AwdlBaManager ba;
  ba.reset();
  uint8_t req[kBaAddbaFrameBytes] = {};
  (void)AwdlBaManager::buildAddbaAction(req, kSelfMac, kPeerMac, kPianoAwdlBssid, kBaActReq,
                                        5u, 0u, 0u, 64u, 100u, 9u);
  uint64_t holdUntil = 0u;
  CHECK(ba.enqueueRxFrame(req, sizeof(req), 20000u, holdUntil));
  CHECK(ba.rxCount == 1u);

  uint16_t seq = 1u;
  uint32_t reoCalls = 0u;
  uint32_t txAttempts = 0u;
  // Turn 1: setupReo succeeds, txMgmt transiently fails (WMI credit busy) -> ADDBA Request MUST stay queued
  ba.drainRxEvents(
      20010u, true, seq, kSelfMac,
      [&](const uint8_t *sa) { return ba.ensurePeer(sa, true, 2u); },
      [&](const uint8_t *, uint8_t, uint16_t, uint16_t) { ++reoCalls; return true; },
      [&](const uint8_t *, uint32_t) { ++txAttempts; return false; });
  CHECK(ba.reqRx == 1u && ba.respTx == 0u && ba.baRxOkCount() == 0u);
  CHECK(ba.rxCount == 1u && reoCalls == 1u && txAttempts == 1u);

  // Turn 2: txMgmt succeeds -> does NOT duplicate setupReo or reqRx, pops queue, marks baRxOk=1
  ba.drainRxEvents(
      20011u, true, seq, kSelfMac,
      [&](const uint8_t *sa) { return ba.ensurePeer(sa, true, 2u); },
      [&](const uint8_t *, uint8_t, uint16_t, uint16_t) { ++reoCalls; return true; },
      [&](const uint8_t *, uint32_t) { ++txAttempts; return true; });
  CHECK(ba.reqRx == 1u && ba.respTx == 1u && ba.baRxOkCount() == 1u);
  CHECK(ba.rxCount == 0u && reoCalls == 1u && txAttempts == 2u);

  // Teardown must reset peer BA state so subsequent vdev 3 bringups never keep stale baRxOk=1.
  ba.resetPeersOnly();
  CHECK(ba.baRxOkCount() == 0u && ba.baTxOkCount() == 0u && ba.activePeerCount() == 0u);
  CHECK(ba.reqRx == 1u && ba.respTx == 1u);
}

static void testHttActionOnlyModeAndMonitorTransitions()
{
  uint8_t stockBuf[kHttRxSelectionWords * 4u] = {};
  uint8_t actBuf[kHttRxSelectionWords * 4u] = {};
  uint8_t fullBuf[kHttRxSelectionWords * 4u] = {};
  const uint32_t nStock = httBuildRxSelection(stockBuf, sizeof(stockBuf), 0u);
  const uint32_t nAct = buildAwdlRxSelectionHostBuf(actBuf, sizeof(actBuf), 0u, true, true);
  const uint32_t nFull = buildAwdlRxSelectionHostBuf(fullBuf, sizeof(fullBuf), 0u, true, false);
  CHECK(nStock == kHttRxSelectionWords * 4u && nAct == nStock && nFull == nStock);
  // ACTION-ONLY (default MO-only): flags1=0x4800 (NEVER BIT 9 FP_MGMT_ACTION), info2=LogMgmt only, flags3 == stock
  CHECK(dpdetail::get32(actBuf + 4u * 3u) == kHttRxSelFlags1ActionMoOnly);
  CHECK((dpdetail::get32(actBuf + 4u * 3u) & (1u << 9u)) == 0u);
  CHECK(dpdetail::get32(actBuf + 4u * 5u) == dpdetail::get32(stockBuf + 4u * 5u));
  CHECK((dpdetail::get32(actBuf + 4u * 5u) & kHttRxSelFlags3MoData) == 0u);
  CHECK(dpdetail::get32(actBuf + 4u * kHttSelWordInfo2) == kHttRxSelInfo2LogMgmt);
  // FULL AWDL (ROC): flags1=0x4800 (MO-only), flags3 includes MO_DATA and info2 includes LogMgmtData
  CHECK(dpdetail::get32(fullBuf + 4u * 3u) == kHttRxSelFlags1ActionMoOnly);
  CHECK((dpdetail::get32(fullBuf + 4u * 3u) & (1u << 9u)) == 0u);
  CHECK((dpdetail::get32(fullBuf + 4u * 5u) & kHttRxSelFlags3MoData) == kHttRxSelFlags3MoData);
  CHECK(dpdetail::get32(fullBuf + 4u * kHttSelWordInfo2) == kHttRxSelInfo2LogMgmtData);

  // MonStatus ACTION-ONLY also excludes MO_DATA and never sets BIT 9; reset keeps kHttRxSelRxMon cleanly
  uint8_t monAct[kHttRxSelectionWords * 4u] = {};
  uint8_t monOff[kHttRxSelectionWords * 4u] = {};
  CHECK(buildAwdlRxSelectionMonStatus(monAct, sizeof(monAct), 0u, true, true) == sizeof(monAct));
  CHECK(dpdetail::get32(monAct + 4u * 3u) == kHttRxSelFlags1ActionMoOnly);
  CHECK((dpdetail::get32(monAct + 4u * 3u) & (1u << 9u)) == 0u);
  CHECK(dpdetail::get32(monAct + 4u * 5u) == 0u);
  CHECK(dpdetail::get32(monAct + 4u * kHttSelWordInfo2) == kHttRxSelInfo2LogMgmt);
  CHECK(buildAwdlRxSelectionMonStatus(monOff, sizeof(monOff), 0u, false, false) == sizeof(monOff));
  CHECK((dpdetail::get32(monOff + 0u) & kHttRxSelRxMon) == kHttRxSelRxMon);
  CHECK(dpdetail::get32(monOff + 4u * 3u) == 0u && dpdetail::get32(monOff + 4u * 5u) == 0u);

  // MonitorVdevEngine skipVdev transitions: kOff -> kActive(actionOnly=true) -> kActive(actionOnly=false) -> kOff
  MonitorVdevEngine mon;
  mon.reset();
  mon.skipVdev = true;
  uint64_t nowMs = 30000u;
  for (int i = 0; i < 10 && mon.state != MonState::kActive; ++i) {
    const auto act = mon.step(true, false, 5745u, nowMs, true);
    CHECK(act.kind == MonitorVdevEngine::Action::Kind::kSendHttCfg);
    CHECK(act.enableAwdl && act.actionOnly);
    mon.onCommandSent(act, nowMs);
    nowMs += 1u;
  }
  CHECK(mon.state == MonState::kActive && mon.actionOnly && mon.ownsErrDst());

  // Switching from actionOnly=true to actionOnly=false reconfigures in place without teardown
  const auto swAct = mon.step(true, false, 5745u, nowMs, false);
  CHECK(swAct.kind == MonitorVdevEngine::Action::Kind::kSendHttCfg && swAct.enableAwdl && !swAct.actionOnly);
  mon.onCommandSent(swAct, nowMs);
  for (int i = 0; i < 10 && mon.state != MonState::kActive; ++i) {
    const auto a = mon.step(true, false, 5745u, nowMs, false);
    if (a.kind != MonitorVdevEngine::Action::Kind::kNone) {
      CHECK(a.enableAwdl && !a.actionOnly);
      mon.onCommandSent(a, nowMs);
    }
    nowMs += 1u;
  }
  CHECK(mon.state == MonState::kActive && !mon.actionOnly && mon.ownsErrDst());

  // Restoring to kOff clears actionOnly and errDst ownership
  for (int i = 0; i < 10 && mon.state != MonState::kOff; ++i) {
    const auto a = mon.step(false, true, 5745u, nowMs, false);
    if (a.kind != MonitorVdevEngine::Action::Kind::kNone) {
      CHECK(!a.enableAwdl && !a.actionOnly);
      mon.onCommandSent(a, nowMs);
    }
    nowMs += 1u;
  }
  CHECK(mon.state == MonState::kOff && !mon.ownsErrDst());
}

static void testAddbaTeardownBarriersAndUnmapRecovery()
{
  uint8_t wmiBuf[256] = {};

  // Verify assocBuildAddbaSend (WMI_ADDBA_SEND_CMDID 0x08002, tag 0x0a1, 5 words)
  {
    WmiWriter w;
    const uint32_t len = assocBuildAddbaSend(w, wmiBuf, sizeof(wmiBuf), kAwdlHwdpVdevId, kPeerMac, 0u, 64u);
    CHECK(len == 4u + 4u + 5u * 4u);
    CHECK(wmiGet(wmiBuf, 0u) == kWmiCmdAddbaSend);
    uint32_t sz = 0u;
    const uint8_t *cmd = wmiFind(wmiBuf + 4u, len - 4u, kWmiTagAddbaSendCmd, &sz);
    CHECK(cmd && sz == 5u * 4u && wmiGet(cmd, 0u) == kAwdlHwdpVdevId && wmiGet(cmd, 4u) == 64u);
  }

  // Verify IEEE 802.3 length-framed AWDL encap (len <= 1500 = 0x05dc for awdl0 MTU 1484).
  {
    uint8_t eth[14u + 1484u] = {};
    std::memcpy(eth + 0u, kPeerMac, 6u);
    std::memcpy(eth + 6u, kSelfMac, 6u);
    eth[12] = 0x86u;
    eth[13] = 0xddu;
    eth[14] = 0x60u;
    eth[14u + 1483u] = 0x5au;
    uint8_t out[1600] = {};
    const uint32_t n = encapEthToAwdl8023(eth, sizeof(eth), kSelfMac, 0x0123u, out, sizeof(out));
    CHECK(n == 14u + 1500u);
    CHECK(out[12] == 0x05u && out[13] == 0xdcu);
    CHECK(out[14] == 0xaau && out[15] == 0xaau && out[16] == 0x03u && out[19] == 0xf2u && out[20] == 0x08u);
    CHECK(out[22] == 0x03u && out[23] == 0x04u && out[24] == 0x23u && out[25] == 0x01u);
    CHECK(out[28] == 0x86u && out[29] == 0xddu && out[30] == 0x60u && out[30u + 1483u] == 0x5au);
  }

  // Verify HTT_T2H_PEER_UNMAP2 zero-MAC recovery invalidates prior PEER_MAP2 by peerId
  {
    HttRx rx;
    renew(rx);
    uint8_t mapMsg[16] = {};
    httdetail::put32(mapMsg + 0u, kHttT2hPeerMap2 | (kAwdlHwdpVdevId << 8u) | (14u << 16u));
    for (unsigned i = 0; i < 4; ++i) mapMsg[4u + i] = kPeerMac[i];
    mapMsg[8] = kPeerMac[4];
    mapMsg[9] = kPeerMac[5];
    httdetail::put32(mapMsg + 12u, 0x0042u);
    httReceive(rx, mapMsg, sizeof(mapMsg));
    CHECK(rx.peerMaps == 1u && rx.peerUnmaps == 0u);
    CHECK(httPeerMapOf(rx, kAwdlHwdpVdevId, kPeerMac) != nullptr);

    uint8_t unmapMsg[12] = {};  // zero MAC bytes, only peerId=14
    httdetail::put32(unmapMsg + 0u, kHttT2hPeerUnmap2 | (kAwdlHwdpVdevId << 8u) | (14u << 16u));
    httReceive(rx, unmapMsg, sizeof(unmapMsg));
    CHECK(rx.peerMaps == 1u && rx.peerUnmaps == 1u);
    CHECK(httPeerMapOf(rx, kAwdlHwdpVdevId, kPeerMac) == nullptr);
  }

  // Verify DELBA wait barrier, WMI_PEER_REORDER_QUEUE_REMOVE wire format, and HTT_T2H_PEER_UNMAP teardown barrier
  uint64_t nowMs = 40000u;
  {
    AwdlHwdpEngine eng;
    eng.reset();
    std::memcpy(eng.selfMac, kSelfMac, 6u);
    eng.enabled = true;
    eng.reqBwMhz = 80u;
    CHECK(eng.vdevType() == kWmiVdevTypeStation && eng.dataPeerType() == kWmiPeerTypeTdls);
    CHECK(eng.wmiTxEncapType() == kWmiTxRxNativeWifi && eng.bankConfig() == kDpBankAwdlNativeIdx);
    CHECK(eng.beaconIntervalTu() == 100u);
    std::vector<HwdpOp> upOps;
    driveBringup(eng, 5745u, nowMs, upOps);
    CHECK(eng.isActive());
    eng.beginTeardown(false, nowMs);
    AwdlHwdpEngine::StepContext ctx;
    ctx.nowMs = nowMs;
    ctx.inFlightTcl = 0u;
    ctx.delbaDone = false;
    const HwdpOp reoOp = eng.step(ctx);
    CHECK(reoOp == HwdpOp::kTeardownReoLocal);
    eng.delbaWaitPending = true;
    eng.onOpDone(reoOp, true, nowMs);
    CHECK(eng.state == HwdpState::kTeardownDelbaWait);
    // Before 30ms timeout and before delbaDone, must NOT send VDEV_DOWN!
    ctx.nowMs = nowMs + 10u;
    CHECK(eng.step(ctx) == HwdpOp::kNone && eng.state == HwdpState::kTeardownDelbaWait);
    // Once delbaDone arrives, immediately advances to VDEV_DOWN!
    ctx.delbaDone = true;
    CHECK(eng.step(ctx) == HwdpOp::kSendVdevDown && eng.state == HwdpState::kTeardownVdevDown);
    CHECK(!eng.delbaWaitPending);

    // Verify WMI_PEER_REORDER_QUEUE_REMOVE wire format (0x06014, tag 0x226, 4 words, tidMask=0x1ffff)
    WmiWriter rw;
    uint8_t rbuf[64] = {};
    const uint32_t rlen = assocBuildReorderQueueRemove(rw, rbuf, sizeof(rbuf), kAwdlHwdpVdevId, kPeerMac, 0x1ffffu);
    CHECK(rlen == 4u + 4u + kWmiReorderQueueRemoveWords * 4u);
    CHECK(wmiGet(rbuf, 0u) == kWmiCmdPeerReorderQueueRemove);
    CHECK((wmiGet(rbuf, 1u) >> kWmiTlvTagShift) == kWmiTagReorderQueueRemoveCmd);
    CHECK(wmiGet(rbuf, 2u) == kAwdlHwdpVdevId);
    CHECK(wmiGet(rbuf, 5u) == 0x1ffffu);

    // Verify HTT_T2H_PEER_UNMAP teardown barrier: PEER_DELETE_RESP alone must wait for peerUnmapped!
    eng.onOpDone(HwdpOp::kSendVdevDown, true, nowMs + 12u);
    CHECK(eng.step(ctx) == HwdpOp::kSendPeerDelete);
    eng.onOpDone(HwdpOp::kSendPeerDelete, true, nowMs + 13u);
    CHECK(eng.state == HwdpState::kTeardownWaitPeerDel);
    CHECK(eng.onPeerDeleteResp(kAwdlHwdpVdevId, nowMs + 14u));
    ctx.nowMs = nowMs + 20u;
    ctx.peerUnmapped = false;
    CHECK(eng.step(ctx) == HwdpOp::kNone && eng.state == HwdpState::kTeardownWaitPeerDel);
    ctx.peerUnmapped = true;
    CHECK(eng.step(ctx) == HwdpOp::kSendAnchorDelete && eng.state == HwdpState::kTeardownAnchorDelete);
  }
}

int main()
{
  testBringupAndStrictTeardownOrder();
  testFiveSleepWakeCyclesAndCh44();
  testInPlaceChannelSwitchToCh36();
  testBaDrainRetryPreservesAddbaRequest();
  testHttActionOnlyModeAndMonitorTransitions();
  testAddbaTeardownBarriersAndUnmapRecovery();
  if (gFailures) {
    std::printf("awdl_hwdp_lifecycle_host: %d FAILURES (%d checks)\n", gFailures, gChecks);
    return 1;
  }
  std::printf("awdl_hwdp_lifecycle_host: ALL PASS (%d checks, 0 failures)\n", gChecks);
  return 0;
}
