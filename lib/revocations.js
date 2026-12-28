'use strict';

const { checkPeer } = require('./credentials.js');

const LIST_ERROR = 'revocations must be an array';
const TIME_ERROR = 'time must be an integer of milliseconds since 1970';
// The years 2001 to 5138. Seconds or microseconds of today are outside, and
// would revoke nothing or never be forgotten.
const MIN_TIME = 1e12;
const MAX_TIME = 1e14;

const check = (revocation) => {
  const { peer, time } = revocation ?? {};
  checkPeer(peer);
  const isTime = Number.isInteger(time) && time >= MIN_TIME && time < MAX_TIME;
  if (!isTime) throw new Error(TIME_ERROR);
};

// Remember a cutoff until even a credential with the maximum lifetime
// issued in that second has expired.
class Revocations {
  #nextExpiry = Infinity;

  constructor(credentialTtl) {
    this.credentialTtl = credentialTtl;
    // Expiry of each revocation in seconds, in the order of arrival
    this.expiries = new Map();
  }

  // An invalid list changes nothing
  add(list) {
    if (!Array.isArray(list)) throw new Error(LIST_ERROR);
    for (let i = 0; i < list.length; i++) check(list[i]);
    this.sweep();
    for (let i = 0; i < list.length; i++) {
      const { peer, time } = list[i];
      const issued = Math.floor(time / 1000);
      if (this.has(peer, issued)) continue;
      const expiry = issued + this.credentialTtl;
      this.expiries.delete(peer);
      this.expiries.set(peer, expiry);
      this.#nextExpiry = Math.min(this.#nextExpiry, expiry);
    }
  }

  has(peer, issued) {
    const expiry = this.expiries.get(peer);
    return expiry !== undefined && issued <= expiry - this.credentialTtl;
  }

  // A restored list can arrive in any order. Skip scans until an expiry.
  sweep(now = Date.now()) {
    const second = Math.floor(now / 1000);
    if (second < this.#nextExpiry) return;
    this.#nextExpiry = Infinity;
    for (const entry of this.expiries) {
      const expiry = entry[1];
      if (expiry <= second) this.expiries.delete(entry[0]);
      else this.#nextExpiry = Math.min(this.#nextExpiry, expiry);
    }
  }
}

module.exports = { Revocations };
