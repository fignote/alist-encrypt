import crypto from 'crypto'
import { Transform } from 'stream'

class AesCTR {
  constructor(password, sizeSalt) {
    this.password = password
    this.sizeSalt = sizeSalt + ''
    // check base64
    if (password.length !== 32) {
      this.passwdOutward = crypto.pbkdf2Sync(this.password, 'AES-CTR', 1000, 16, 'sha256').toString('hex')
    } else {
      this.passwdOutward = password
    }

    // create file aes-ctr key
    const passwdSalt = this.passwdOutward + sizeSalt
    this.key = crypto.createHash('md5').update(passwdSalt).digest()
    this.iv = crypto.createHash('md5').update(this.sizeSalt).digest()
    // copy to sourceIv
    const ivBuffer = Buffer.alloc(this.iv.length)
    this.iv.copy(ivBuffer)
    this.sourceIv = ivBuffer
    this.cipher = null

    this._initCipher()
  }

    _initCipher() {
    // 每次创建新的 cipher 实例，避免状态污染
    const ivCopy = Buffer.alloc(this.sourceIv.length)
    this.sourceIv.copy(ivCopy)
    this.cipher = crypto.createCipheriv('aes-128-ctr', this.key, ivCopy)
  }

  encrypt(messageBytes) {
    if (!this.cipher) {
      this._initCipher()
    }
    return this.cipher.update(messageBytes)
  }

  decrypt(messageBytes) {
    if (!this.cipher) {
      this._initCipher()
    }
    return this.cipher.update(messageBytes)
  }

  // reset position
  async setPositionAsync(position) {
    const ivBuffer = Buffer.alloc(this.sourceIv.length)
    this.sourceIv.copy(ivBuffer)
    this.iv = ivBuffer
    const increment = parseInt(position / 16)
    this.incrementIV(increment)

    //  create new Cipheriv
    this.cipher = crypto.createCipheriv('aes-128-ctr', this.key, this.iv)

    const offset = position % 16
    if (offset > 0) {
      const buffer = Buffer.alloc(offset)
      this.cipher.update(buffer)
    }
  }

  encryptTransform() {
    return new Transform({
      highWaterMark: 64 * 1024, // 添加缓冲控制
      // use anonymous func make sure `this` point to rc4
      transform: (chunk, encoding, next) => {
        try {
          const encrypted = this.encrypt(chunk)
          next(null, encrypted)
        } catch (err) {
          next(err)
        }
      },
    })
  }

  decryptTransform() {
    return new Transform({
      highWaterMark: 64 * 1024, // 添加缓冲控制
      transform: (chunk, encoding, next) => {
        try {
          const decrypted = this.decrypt(chunk)
          next(null, decrypted)
        } catch (err) {
          next(err)
        }
      },
    })
  }

  incrementIV(increment) {
    const MAX_UINT32 = 0xffffffff
    const incrementBig = ~~(increment / MAX_UINT32)
    const incrementLittle = (increment % MAX_UINT32) - incrementBig
    // split the 128bits IV in 4 numbers, 32bits each
    let overflow = 0
    for (let idx = 0; idx < 4; ++idx) {
      let num = this.iv.readUInt32BE(12 - idx * 4)
      let inc = overflow
      if (idx === 0) inc += incrementLittle
      if (idx === 1) inc += incrementBig
      num += inc
      const numBig = ~~(num / MAX_UINT32)
      const numLittle = (num % MAX_UINT32) - numBig
      overflow = numBig
      this.iv.writeUInt32BE(numLittle, 12 - idx * 4)
    }
  }

  // 添加清理方法
  destroy() {
    if (this.cipher) {
      this.cipher = null
    }
  }
}

export default AesCTR
