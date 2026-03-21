'use strict'
import fs from 'fs'
import path from 'path'

import mkdirp from 'mkdirp'
import FlowEnc from './flowEnc'
import { encodeName, decodeName } from './commonUtil'

export function searchFile(filePath: string) {
  const fileArray: { size: number; filePath: string }[] = []
  const files = fs.readdirSync(filePath)
  files.forEach((child) => {
    const filePath2 = path.join(filePath, child),
      info = fs.statSync(filePath2)
    if (info.isDirectory()) {
      const deepArr = searchFile(filePath2)
      fileArray.push(...deepArr)
    } else {
      const data = { size: info.size, filePath: filePath2 }
      fileArray.push(data)
    }
  })
  return fileArray
}

// encrypt
export async function encryptFile(
  password: string,
  encType: string,
  enc: 'enc' | 'dec',
  encPath: string,
  outPath?: string,
  encName?: boolean | string
) {
  const start = Date.now()
  const interval = setInterval(() => {
    console.log(new Date(), 'waiting finish!!!')
  }, 2000)
  if (!path.isAbsolute(encPath)) {
    encPath = path.join(process.cwd(), encPath)
  }
  outPath = outPath || path.join(process.cwd(), 'outFile', Date.now().toString())

  if (!fs.existsSync(encPath)) {
    console.log('you input filePath is not exists ')
    return
  }
  // init outpath dir
  if (!fs.existsSync(outPath)) {
    mkdirp.sync(outPath)
  }
  // input file path
  const allFilePath = searchFile(encPath)
  const tempDir = path.join(outPath, '.temp')
  if (!fs.existsSync(tempDir)) {
    mkdirp.sync(tempDir)
  }

  // 修改：使用队列控制并发，减少到 10-15 个
  const CONCURRENT_LIMIT = 10
  let promiseArr = []

  for (const fileInfo of allFilePath) {
    const { filePath, size } = fileInfo

    if (size === 0) {
      continue
    }

    let relativePath = filePath.substring(encPath.length)
    const fileName = path.basename(relativePath),
      ext = path.extname(relativePath),
      childPath = path.dirname(relativePath)
    
    if (enc === 'enc' && encName) {
      const newFileName = encodeName(password, encType, fileName) + ext
      relativePath = path.join(childPath, newFileName)
    }
    if (enc === 'dec' && encName) {
      const newFileName = decodeName(password, encType, ext !== '' ? fileName.substring(0, fileName.length - ext.length) : fileName)
      if (newFileName) {
        relativePath = path.join(childPath, newFileName)
      }
    }

    const outFilePath = path.join(outPath, relativePath)
    const outFilePathTemp = path.join(tempDir, relativePath)
    mkdirp.sync(path.dirname(outFilePathTemp))
    mkdirp.sync(path.dirname(outFilePath))

    // 开始加密/解密
    const promise = new Promise<void>((resolve, reject) => {
      const flowEnc = new FlowEnc(password, encType, size)
      const writeStream = fs.createWriteStream(outFilePathTemp)
      const readStream = fs.createReadStream(filePath)

      // 添加错误处理和完整的流监听
      readStream.on('error', reject)
      writeStream.on('error', reject)

      readStream
        .pipe(enc === 'enc' ? flowEnc.encryptTransform() : flowEnc.decryptTransform())
        .pipe(writeStream)

      writeStream.on('finish', () => {
        console.log('@@finish filePath', filePath, outFilePathTemp)
        fs.renameSync(outFilePathTemp, outFilePath)
        if (flowEnc.encryptFlow?.destroy) {
          flowEnc.encryptFlow.destroy()
        }
        resolve()
      })

      writeStream.on('error', reject)
      flowEnc.encryptFlow.destroy?.()
    })

    promiseArr.push(promise)

    if (promiseArr.length > CONCURRENT_LIMIT) {
      await Promise.all(promiseArr)
      promiseArr = []
    }
  }
  await Promise.all(promiseArr)
  fs.rmSync(tempDir, { recursive: true })
  FlowEnc.clearCache()
  console.log('@@all finish', ((Date.now() - start) / 1000).toFixed(2) + 's')
  clearInterval(interval)
}

export function convertFile(...args: [password: string, encType: string, enc: 'enc' | 'dec', encPath: string, outPath?: string, encName?: string]) {
  const statTime = Date.now()
  if (args.length > 3) {
    encryptFile(...args).then(() => {
      console.log('all file finish enc!!! time:', Date.now() - statTime)
      process.exit(0)
    })
  } else {
    console.error('input error， example param:nodejs-linux passwd12345 rc4 enc ./myfolder /tmp/outPath encname  ')
    process.exit(1)
  }
}
