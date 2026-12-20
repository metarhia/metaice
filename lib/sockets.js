'use strict';

const CLOSED_CODES = ['ERR_SOCKET_DGRAM_NOT_RUNNING', 'ERR_SERVER_NOT_RUNNING'];

const closeSocket = (socket) =>
  new Promise((resolve, reject) => {
    const finish = (error) => {
      if (error && !CLOSED_CODES.includes(error.code)) reject(error);
      else resolve();
    };
    try {
      socket.close(finish);
    } catch (error) {
      finish(error);
    }
  });

// The 5-tuple that identifies an allocation and a stream connection
const tuple = (transport, local, remote) => {
  const server = `${local.address}:${local.port}`;
  return `${transport}:${server}:${remote.address}:${remote.port}`;
};

module.exports = { closeSocket, tuple };
