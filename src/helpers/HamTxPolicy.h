#pragma once

/*
 * HamTxPolicy -- per-packet TX power selection for dual-use (Part 15 / Part 97) MeshCore nodes.
 *
 * Every outbound packet is classified as either:
 *
 *   HAM_TX_PUBLIC     content anyone can read: adverts (signed plaintext), ACKs, traces,
 *                     discovery/control, and group messages whose MAC verifies against a
 *                     *publicly known* key (the default Public channel, or a #hashtag
 *                     channel listed with 'ham channel add').
 *
 *   HAM_TX_ENCRYPTED  everything else: direct messages, logins/requests/responses, returned
 *                     paths, anon requests, raw/custom data, and group messages on private
 *                     (random-key) channels or unlisted hashtag channels.
 *
 * PUBLIC packets are sent at 'pub_dbm' (amateur power), ENCRYPTED packets at 'enc_dbm'.
 * The classification is applied to everything the node transmits, including packets it is
 * only forwarding, which is what matters for a repeater.
 *
 * Fail-safe rules:
 *   - Ham mode is only ACTIVE when enabled AND a callsign is set AND the callsign appears as a
 *     whole word in the name *as actually sent in adverts* (adverts cut long names to 31 bytes,
 *     or 23 with a location). The owner passes that advert name in as 'node_name'.
 *     If not active, every packet uses the normal 'set tx' power.
 *   - Anything that can't be positively identified as public is ENCRYPTED.
 *   - Encrypted packets are only sent if the radio confirms it accepted the private power;
 *     otherwise the owner drops the packet (see selectPower's must_apply).
 *   - Settings are stored with a CRC-16 in two copies (/ham_prefs + /ham_prefs.bak). If both
 *     are damaged, ham mode stays OFF.
 *
 * Station ID ("ham id", on by default): every advert carries the node name, and so the
 * callsign. While ham mode is ON, if the node has sent anything at public power since its
 * last advert, and 'id_interval_secs' (default 9 min) has passed since that last advert, the
 * owner is asked to send a zero-hop advert. ANY self advert (scheduled, manual, or this one)
 * restarts the timer. A node that hasn't sent public traffic sends no extra adverts at all.
 * Smart ID: once due, the ID waits (up to a hard deadline, at most 9m45s after the last ID)
 *   - for a quiet moment on the channel (no RX/TX for HAM_ID_QUIET_MS), and
 *   - for the node's own scheduled advert, if that will go out before the deadline anyway.
 */

#include <Arduino.h>   // needed for PlatformIO
#include <Packet.h>
#include <helpers/IdentityStore.h>   // FILESYSTEM

#ifndef HAM_MAX_TAGS
  #define HAM_MAX_TAGS          8
#endif
#define HAM_TAG_MAX_LEN        24    // incl. leading '#' and null terminator
#define HAM_CALLSIGN_MAX_LEN   11

#ifndef HAM_PUB_TX_POWER
  #ifdef LORA_TX_POWER
    #define HAM_PUB_TX_POWER   LORA_TX_POWER
  #else
    #define HAM_PUB_TX_POWER   20
  #endif
#endif
#ifndef HAM_ID_INTERVAL_SECS
  #define HAM_ID_INTERVAL_SECS 540   // 9 min: a little under 10 so queue/channel delays can't push it over
#endif
#ifndef HAM_ID_QUIET_MS
  #define HAM_ID_QUIET_MS      3000  // busy-channel hold: wait for this much silence before an ID
#endif
#ifndef HAM_ID_MAX_HOLD_MS
  #define HAM_ID_MAX_HOLD_MS   45000 // ...but never hold longer than this past the interval
#endif
#define HAM_ID_HARD_DEADLINE_MS 585000UL  // 9m45s: an ID is never held past this (10 min rule)
#ifndef HAM_ENC_TX_POWER
  #define HAM_ENC_TX_POWER     10
#endif
/**
 * Did the radio accept the last setTxPower()? Uses RadioLibWrapper::lastTxPowerOk() when the
 * driver has it; drivers without it (e.g. ESP-NOW) are assumed OK.
 */
template<typename R> static inline auto hamTxPowerOk(R& r, int) -> decltype(r.lastTxPowerOk()) { return r.lastTxPowerOk(); }
template<typename R> static inline bool hamTxPowerOk(R&, long) { return true; }
template<typename R> static inline bool hamTxPowerOk(R& r) { return hamTxPowerOk(r, 0); }

enum HamTxClass : uint8_t {
  HAM_TX_PUBLIC    = 0,
  HAM_TX_ENCRYPTED = 1,
};

struct HamTxPrefs {
  uint8_t  enabled;
  int8_t   pub_dbm;
  int8_t   enc_dbm;
  uint8_t  id_off;           // 1 = automatic station ID disabled
  uint16_t id_interval_secs; // station ID interval (60..600)
  uint16_t unused3;          // layout kept so existing /ham_prefs files still load
  char     callsign[HAM_CALLSIGN_MAX_LEN];
  char     tags[HAM_MAX_TAGS][HAM_TAG_MAX_LEN];
};

class HamTxPolicy {
  HamTxPrefs _prefs;
  const uint8_t* _self_pub_key;

  struct KnownKey {
    uint8_t secret[32];   // 16-byte AES key, zero padded (as used by Mesh for HMAC)
    uint8_t hash;
  };
  KnownKey _public;
  KnownKey _tag_keys[HAM_MAX_TAGS];

  // stats
  uint32_t _n_pub, _n_enc, _n_ids, _n_vetoed;
  bool _load_failed;             // a settings file existed but was damaged (ham mode forced OFF)

  // station ID state
  unsigned long _last_id_ms;     // when our last advert went out (0 = boot)
  unsigned long _id_queued_ms;   // 0 = no ID waiting to go out
  unsigned long _last_activity_ms; // last time the channel was busy (RX or our own TX)
  uint32_t _n_ids_held, _n_ids_merged;
  bool _merge_pending;
  bool _pub_since_id;            // sent public traffic since our last advert?

  // band check: edges of the signal the radio is actually using, in kHz (0 = not told yet)
  uint32_t _lo_khz, _hi_khz;

  bool isSelfAdvert(const mesh::Packet* pkt) const;

  void rebuildKeys();
  bool matchesKnownKey(const uint8_t* payload, int len) const;
  int  findTag(const char* name) const;
  void nameProblem(char* reply, const char* prefix, const char* advert_name, const char* full_name) const;
  void listChannels(char* reply) const;
  bool inHamBand() const;
  void bandProblem(char* reply, const char* prefix) const;

public:
  HamTxPolicy();

  void begin(const uint8_t* self_pub_key) { _self_pub_key = self_pub_key; rebuildKeys(); }
  void load(FILESYSTEM* fs);
  bool save(FILESYSTEM* fs);

  /** owner calls this every time it sets the radio's frequency/bandwidth (incl. temp radio params) */
  void setRadio(float freq_mhz, float bw_khz);

  static void deriveHashtagKey(const char* name, uint8_t secret16[16]);

  /** classify a packet that is about to be transmitted */
  HamTxClass classify(const mesh::Packet* pkt) const;

  /** true if per-packet power switching is in effect (enabled + callsign in node name + radio in a US ham band) */
  bool isActive(const char* node_name) const;
  /** short reason why ham mode isn't active, or NULL if it is */
  const char* inactiveReason(const char* node_name) const;

  /**
   * Called just before a packet goes on air. Returns the TX power (dBm) to use.
   * When not active, returns 'default_dbm'.
   */
  int8_t selectPower(const mesh::Packet* pkt, const char* node_name, int8_t default_dbm, unsigned long now_ms, bool& must_apply);

  /** the owner dropped a packet because the radio rejected the power change */
  void onTxVetoed() { _n_vetoed++; }

  /** true when the owner should send a zero-hop self advert as the station ID */
  /**
   * ms_until_sched_advert: ms until the owner's next scheduled self advert, or -1 if none.
   */
  bool isStationIdDue(const char* node_name, unsigned long now_ms, long ms_until_sched_advert = -1);
  /** owner calls this whenever the channel is busy (packet received or sent) */
  void onChannelActivity(unsigned long now_ms) { _last_activity_ms = now_ms; }
  /** cheap pre-check so the owner only builds the advert name when an ID could be due */
  bool idPending() const { return _pub_since_id && !_prefs.id_off && _prefs.enabled; }
  void onStationIdQueued(unsigned long now_ms) { _id_queued_ms = now_ms ? now_ms : 1; }

  /**
   * Handles 'ham ...' CLI commands. Returns true if the command was a ham command (reply filled in).
   * Sets 'dirty' when prefs changed and should be saved.
   */
  bool handleCommand(const char* command, char* reply, const char* node_name, const char* full_name, bool& dirty);

  const HamTxPrefs& prefs() const { return _prefs; }
};
