package com.tapdrop.app
import android.nfc.cardemulation.HostApduService
import android.os.Bundle
import java.security.SecureRandom
class TapCardService : HostApduService() {
 companion object { val token = ByteArray(16).also { SecureRandom().nextBytes(it) }; val select = byteArrayOf(0,0xA4.toByte(),4,0,8,0xF0.toByte(),0x54,0x41,0x50,0x44,0x52,0x4F,0x50) }
 override fun processCommandApdu(commandApdu: ByteArray?, extras: Bundle?): ByteArray = if(commandApdu?.contentEquals(select)==true) token + byteArrayOf(0x90.toByte(),0) else byteArrayOf(0x6A,0x82.toByte())
 override fun onDeactivated(reason:Int) {}
}