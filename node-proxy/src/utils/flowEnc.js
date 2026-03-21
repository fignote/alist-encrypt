'use strict'

import MixEnc from './mixEnc'
import Rc4Md5 from './rc4Md5'
import AesCTR from './aesCTR'

const cachePasswdOutward = new Map()
const MAX_CACHE_SIZE = 15
const CACHE_TIMEOUT = 30 * 60 * 1000 // 30 分钟过期

class FlowEnc {
  constructor(password, encryptType = 'mix', fileSize = 0) {
    fileSize *= 1
    let encryptFlow = null
    if (encryptType === 'mix') {
      console.log('@@mix', encryptType)
      encryptFlow = new MixEnc(password, fileSize)
      this.passwdOutward = encryptFlow.passwdOutward
    }
    if (encryptType === 'rc4') {
      console.log('@@rc4', encryptType, fileSize)
      encryptFlow = new Rc4Md5(password, fileSize)
      this.passwdOutward = encryptFlow.passwdOutward
    }
    if (encryptType === 'aesctr') {
      console.log('@@AesCTR', encryptType, fileSize)
      encryptFlow = new AesCTR(password, fileSize)
      this.passwdOutward = encryptFlow.passwdOutward
    }
    if (encryptType === null) {
      throw new Error('FlowEnc error')
    }

    // 添加缓存大小检查
    const cacheKey = password + encryptType
    this.addToCache(cacheKey, this.passwdOutward)

    // cachePasswdOutward[password + encryptType] = this.passwdOutward
    this.encryptFlow = encryptFlow
    this.encryptType = encryptType
  }

  addToCache(key, value) {
    // 如果缓存已满，删除最早的条目
    if (cachePasswdOutward.size >= MAX_CACHE_SIZE) {
      const firstKey = cachePasswdOutward.keys().next().value
      cachePasswdOutward.delete(firstKey)
    }
    
    cachePasswdOutward.set(key, {
      value,
      timestamp: Date.now()
    })
  }

  async setPosition(position) {
    await this.encryptFlow.setPositionAsync(position)
  }

  // 加密流转换
  encryptTransform() {
    return this.encryptFlow.encryptTransform()
  }

  decryptTransform() {
    return this.encryptFlow.decryptTransform()
  }

  // 修改：添加清理方法
  static clearCache() {
    cachePasswdOutward.clear()
  }

  static clearExpiredCache() {
    const now = Date.now()
    for (const [key, cached] of cachePasswdOutward.entries()) {
      if (now - cached.timestamp > CACHE_TIMEOUT) {
        cachePasswdOutward.delete(key)
      }
    }
  }
}

FlowEnc.getPassWdOutward = function (password, encryptType) {
  FlowEnc.clearExpiredCache() // 定期清理过期缓存

  const cached = cachePasswdOutward.get(password + encryptType)
  if (cached) {
    return cached.value
  }
  
  const flowEnc = new FlowEnc(password, encryptType, 1)
  return flowEnc.passwdOutward
}

export default FlowEnc
