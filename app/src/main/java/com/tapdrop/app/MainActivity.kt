package com.tapdrop.app
import android.Manifest
import android.app.*
import android.content.*
import android.content.pm.PackageManager
import android.net.Uri
import android.net.wifi.p2p.*
import android.nfc.*
import android.nfc.tech.IsoDep
import android.os.*
import android.provider.OpenableColumns
import android.widget.*
import java.io.*
import java.net.*
import java.security.*
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.*
import javax.crypto.*
import javax.crypto.spec.*

class MainActivity: Activity(), NfcAdapter.ReaderCallback {
 private lateinit var manager: WifiP2pManager
 private lateinit var channel: WifiP2pManager.Channel
 private lateinit var status: TextView
 private lateinit var peers: LinearLayout
 private lateinit var progress: ProgressBar
 private var uri: Uri?=null
 private var scanning=false
 private var sending=false
 private var server: ServerSocket?=null
 private val executor=Executors.newCachedThreadPool()
 private val nfc by lazy { NfcAdapter.getDefaultAdapter(this) }
 private fun log(s:String)=runOnUiThread { status.text=s }
 private fun permitted()=checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)==PackageManager.PERMISSION_GRANTED
 private fun action(ok:()->Unit={})=object:WifiP2pManager.ActionListener {
 override fun onSuccess(){ok()}
 override fun onFailure(reason:Int){log("Wi-Fi Direct error: "+reason)}
 }
 private val receiver=object:BroadcastReceiver(){
 override fun onReceive(c:Context,i:Intent){
 if(!permitted())return
 when(i.action){
 WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> manager.requestPeers(channel){ list ->
 peers.removeAllViews()
 list.deviceList.forEach { d -> peers.addView(Button(this@MainActivity).apply {
 text=d.deviceName
 setOnClickListener { if(uri==null){log("Choose a file first");return@setOnClickListener}
 manager.connect(channel,WifiP2pConfig().apply { deviceAddress=d.deviceAddress;groupOwnerIntent=0 },action{log("Connecting")}) }
 }) }
 }
 WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> manager.requestConnectionInfo(channel){ info ->
 if(info.groupFormed){
 if(info.isGroupOwner){log("Connected as receiver");listen()}
 else if(uri!=null && !sending){sending=true;executor.execute{try{send(info.groupOwnerAddress)}catch(e:Exception){log("Send failed: "+e.message)}finally{sending=false}}}
 }else{server?.close();server=null}
 }
 }
 }
 }
 override fun onCreate(b:Bundle?){
 super.onCreate(b)
 manager=getSystemService(WIFI_P2P_SERVICE) as WifiP2pManager
 channel=manager.initialize(this,mainLooper,null)
 val root=LinearLayout(this).apply{orientation=1;setPadding(32,40,32,24)}
 root.addView(TextView(this).apply{text="TapDrop";textSize=32f})
 fun button(label:String, f:()->Unit){root.addView(Button(this).apply{text=label;setOnClickListener{f()}})}
 button("Choose file"){startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply{type="*/*";addCategory(Intent.CATEGORY_OPENABLE)},10)}
 button("Receive / create group"){if(permitted())manager.createGroup(channel,action{log("Receiver ready; discover this phone from sender")})else requestPermissions(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION),11)}
 button("Discover nearby devices"){if(permitted())manager.discoverPeers(channel,action{log("Discovering")})else requestPermissions(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION),11)}
 button("Scan NFC / toggle"){scanning=!scanning;configureNfc();log(if(scanning)"Touch receiver NFC area" else "NFC scanner off")}
 button("Disconnect"){if(permitted())manager.removeGroup(channel,action());server?.close();server=null}
 peers=LinearLayout(this).apply{orientation=1};root.addView(peers)
 progress=ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal).apply{max=100};root.addView(progress)
 status=TextView(this).apply{text="Keep both apps open. Receiver creates group; sender chooses file and discovers receiver.";textSize=16f};root.addView(status)
 setContentView(ScrollView(this).apply{addView(root)})
 if(!permitted())requestPermissions(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION),11)
 }
 override fun onActivityResult(r:Int,c:Int,d:Intent?){super.onActivityResult(r,c,d);if(r==10&&c==RESULT_OK){uri=d?.data;log("File selected. Discover receiver.")}}
 override fun onResume(){super.onResume();val f=IntentFilter().apply{addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION);addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)}
 if(Build.VERSION.SDK_INT>=33)registerReceiver(receiver,f,Context.RECEIVER_EXPORTED)else registerReceiver(receiver,f);configureNfc()}
 override fun onPause(){super.onPause();unregisterReceiver(receiver);nfc?.disableReaderMode(this)}
 private fun configureNfc(){nfc?.disableReaderMode(this);if(scanning)nfc?.enableReaderMode(this,this,NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,null)}
 override fun onTagDiscovered(tag:Tag){try{val d=IsoDep.get(tag)?:return;d.connect();val r=d.transceive(TapCardService.select);d.close();if(r.size==18&&r[16]==0x90.toByte()&&r[17]==0.toByte())log("NFC detected. Select receiver from Wi-Fi Direct list.")}catch(e:Exception){log("NFC failed: "+e.message)}}
 private fun listen(){if(server!=null)return;try{val s=ServerSocket(37821);server=s;executor.execute{while(!s.isClosed){try{s.accept().use{receive(it)}}catch(e:Exception){if(!s.isClosed)log("Receive failed: "+e.message)}}}}catch(e:Exception){log("Listener failed: "+e.message)}}
 private fun pair()=KeyPairGenerator.getInstance("EC").apply{initialize(256)}.generateKeyPair()
 private fun pub(out:DataOutputStream,k:ByteArray){out.writeInt(k.size);out.write(k);out.flush()}
 private fun pub(input:DataInputStream):ByteArray{val n=input.readInt();require(n in 64..256);return ByteArray(n).also{input.readFully(it)}}
 private fun key(p:KeyPair,remote:ByteArray,a:ByteArray,b:ByteArray):ByteArray{
 val k=KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(remote))
 val secret=KeyAgreement.getInstance("ECDH").apply{init(p.private);doPhase(k,true)}.generateSecret()
 return MessageDigest.getInstance("SHA-256").digest(secret+a+b)
 }
 private fun code(k:ByteArray):String{val h=MessageDigest.getInstance("SHA-256").digest(k);return "%06d".format((((h[0].toInt() and 255) shl 16) or ((h[1].toInt() and 255) shl 8) or (h[2].toInt() and 255))%1000000)}
 private fun approve(msg:String):Boolean{val latch=CountDownLatch(1);var yes=false;runOnUiThread{AlertDialog.Builder(this).setMessage(msg).setPositiveButton("Codes match"){_,_->yes=true;latch.countDown()}.setNegativeButton("Decline"){_,_->latch.countDown()}.setOnCancelListener{latch.countDown()}.show()};return latch.await(60,TimeUnit.SECONDS)&&yes}
 private fun cipher(mode:Int,k:ByteArray,iv:ByteArray)=Cipher.getInstance("AES/GCM/NoPadding").apply{init(mode,SecretKeySpec(k,"AES"),GCMParameterSpec(128,iv))}
 private fun update(n:Long,total:Long)=runOnUiThread{progress.progress=if(total==0L)100 else (n*100/total).toInt()}
 private fun send(host:InetAddress){
 val u=uri?:return
 var name="file";var size=-1L
 contentResolver.query(u,null,null,null,null)?.use{if(it.moveToFirst()){name=it.getString(it.getColumnIndexOrThrow(OpenableColumns.DISPLAY_NAME));size=it.getLong(it.getColumnIndexOrThrow(OpenableColumns.SIZE))}}
 require(size in 0..(512L*1024*1024))
 Socket().use{s->s.connect(InetSocketAddress(host,37821),10000);s.soTimeout=120000
 val out=DataOutputStream(BufferedOutputStream(s.getOutputStream()));val input=DataInputStream(BufferedInputStream(s.getInputStream()))
 val p=pair();val a=p.public.encoded;out.writeInt(0x54445031);out.writeUTF(name.take(160));out.writeLong(size);pub(out,a)
 val b=pub(input);val k=key(p,b,a,b)
 val ok=approve("Compare code "+code(k)+" with receiver before sending "+name)
 out.writeBoolean(ok);out.flush();if(!ok||!input.readBoolean())return
 contentResolver.openInputStream(u)!!.use{src->var remaining=size;val buf=ByteArray(65536)
 while(remaining>0){val n=minOf(remaining,buf.size.toLong()).toInt();DataInputStream(src).readFully(buf,0,n);val iv=ByteArray(12).also{SecureRandom().nextBytes(it)};out.write(iv);out.write(cipher(Cipher.ENCRYPT_MODE,k,iv).doFinal(buf,0,n));remaining-=n;update(size-remaining,size)}
 };out.flush();if(input.readBoolean())log("Transfer verified by receiver")else log("Receiver failed")
 }}
 private fun receive(s:Socket){
 s.soTimeout=120000
 val input=DataInputStream(BufferedInputStream(s.getInputStream()));val out=DataOutputStream(BufferedOutputStream(s.getOutputStream()))
 require(input.readInt()==0x54445031);val name=input.readUTF().take(160).substringAfterLast('/').substringAfterLast('\\');val size=input.readLong();require(size in 0..(512L*1024*1024))
 val a=pub(input);val p=pair();val b=p.public.encoded;pub(out,b);val k=key(p,a,a,b)
 val ok=approve("Receive "+name+"? Compare code "+code(k)+" with sender.")
 val senderOk=input.readBoolean();out.writeBoolean(ok&&senderOk);out.flush();if(!ok||!senderOk)return
 val values=ContentValues().apply{put(android.provider.MediaStore.Downloads.DISPLAY_NAME,name.ifBlank{"file"});put(android.provider.MediaStore.Downloads.MIME_TYPE,"application/octet-stream");put(android.provider.MediaStore.Downloads.IS_PENDING,1)}
 val dest=contentResolver.insert(android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI,values)?:throw IOException("Storage unavailable")
 try{contentResolver.openOutputStream(dest)!!.use{file->var remaining=size
 while(remaining>0){val n=minOf(remaining,65536L).toInt();val iv=ByteArray(12).also{input.readFully(it)};val enc=ByteArray(n+16).also{input.readFully(it)};file.write(cipher(Cipher.DECRYPT_MODE,k,iv).doFinal(enc));remaining-=n;update(size-remaining,size)}
 };contentResolver.update(dest,ContentValues().apply{put(android.provider.MediaStore.Downloads.IS_PENDING,0)},null,null);out.writeBoolean(true);out.flush();log("Saved "+name+" in Downloads")
 }catch(e:Exception){contentResolver.delete(dest,null,null);throw e}
 }
 override fun onDestroy(){server?.close();executor.shutdownNow();super.onDestroy()}
}
