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

// The credentials that a peer got up to a moment. They are told from later
// ones by the expiry in the username, and nothing is left to refuse when the
// last of them expires.
class Revocations {
  #nextExpiry = Infinity;

  constructor(credentialTtl) {
    this.credentialTtl = credentialTtl;
    // The last refused expiry of each peer, in the order of arrival
    this.expiries = new Map();
  }

  // An invalid list changes nothing
  add(list) {
    if (!Array.isArray(list)) throw new Error(LIST_ERROR);
    for (let i = 0; i < list.length; i++) check(list[i]);
    this.sweep();
    for (let i = 0; i < list.length; i++) {
      const { peer, time } = list[i];
      const expiry = Math.floor(time / 1000) + this.credentialTtl;
      if (this.has(peer, expiry)) continue;
      this.expiries.delete(peer);
      this.expiries.set(peer, expiry);
      this.#nextExpiry = Math.min(this.#nextExpiry, expiry);
    }
  }

  has(peer, expiry) {
    return expiry <= (this.expiries.get(peer) ?? 0);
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
