import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import {resolve,dirname,join} from 'node:path';
import assert from 'node:assert/strict';
const exe=resolve(process.argv[2]);
const client=new Client({name:'local-evidence-test',version:'1'});
const transport=new StdioClientTransport({command:exe,args:['--mcp',join(dirname(exe),'demo.pcap')]});
try {
 await client.connect(transport,{timeout:4500});
 const {tools}=await client.listTools();assert.equal(tools.length,3);
 const call=async(name,args={})=>client.callTool({name,arguments:args});
 const value=async(name,args)=>JSON.parse((await call(name,args)).content[0].text);
 const info=await value('capture_summary');assert.equal(info.frames,8);assert.equal(info.tcp,6);
 const frame=await value('frame_evidence',{number:6});assert.equal(frame.protocol,'HTTP');assert.equal(frame.payloadOffset,54);assert.equal(frame.fileOffset,424);
 const {readFileSync}=await import('node:fs');
 const bytes=readFileSync(join(dirname(exe),'demo.pcap'));
 assert.deepEqual(frame.headerRanges,{'ip.src':[26,4],'ip.dst':[30,4],'tcp.srcport':[34,2],'tcp.dstport':[36,2]});
 const [off,width]=frame.headerRanges['tcp.dstport'];assert.equal(bytes.readUIntBE(frame.fileOffset+off,width),80);
 const dns=await value('frame_evidence',{number:1});assert.deepEqual(dns.headerRanges['udp.dstport'],[36,2]);
 assert.equal(bytes.readUInt16BE(dns.fileOffset+36),53);assert.ok(!('tcp.dstport' in dns.headerRanges));
 const match=await value('filter_frames',{filter:'tcp && (http || frame.number == 8)'});assert.deepEqual(match.frames,[6,7,8]);
 for(const args of [{number:0},{number:9},{number:1.5},{number:6,path:'forbidden'},{path:'no'}])assert.ok((await call('frame_evidence',args)).isError);
 assert.ok((await call('capture_summary',{path:'forbidden'})).isError);
 assert.ok((await call('filter_frames',{filter:'tcp && ('})).isError);
 assert.doesNotMatch(JSON.stringify([info,frame,match]),/192\.0|lab.example|GET |HTTP\/1/);
 console.log('PASS SDK handshake, metadata, typed filters, frame ranges, argument rejection and privacy');
} finally {await client.close();}

// Vary both encapsulation and network header length; no packet is transmitted.
const {mkdtempSync,writeFileSync,rmSync,readFileSync}=await import('node:fs');
const {tmpdir}=await import('node:os');
const tmp=mkdtempSync(join(tmpdir(),'hf-ranges-'));
const file=join(tmp,'ranges.pcap');
const check=new Client({name:'offset-test',version:'1'});
try {
 const src=readFileSync(join(dirname(exe),'demo.pcap'));
 const syn=src.subarray(214,268), eth=syn.subarray(0,12), tcp=syn.subarray(34);
 const options=Buffer.concat([eth,Buffer.from('810000010800','hex'),syn.subarray(14,34),Buffer.alloc(4),tcp]);
 options[18]=0x46;options.writeUInt16BE(44,20);
 const v6=Buffer.concat([eth,Buffer.from('86dd6000000000140640','hex'),Buffer.alloc(32),tcp]);
 const records=[options,v6,syn.subarray(0,16)].map(packet=>{
  const header=Buffer.alloc(16);header.writeUInt32LE(packet.length,8);header.writeUInt32LE(packet.length,12);
  return Buffer.concat([header,packet]);
 });
 writeFileSync(file,Buffer.concat([src.subarray(0,24),...records,...Array(63).fill(records[0])]));
 await check.connect(new StdioClientTransport({command:exe,args:['--mcp',file]}),{timeout:4500});
 const capped=await check.callTool({name:'filter_frames',arguments:{filter:'tcp'}});
 const list=JSON.parse(capped.content[0].text);
 assert.equal(list.matched,65);
 assert.deepEqual(list.frames,[1,2,...Array.from({length:62},(_,i)=>i+4)]);
 assert.ok((await check.callTool({name:'filter_frames',arguments:{filter:'tcp',path:'other.pcap'}})).isError);
 const ranges=async number=>JSON.parse((await check.callTool({name:'frame_evidence',arguments:{number}})).content[0].text).headerRanges;
 assert.deepEqual(await ranges(1),{'ip.src':[30,4],'ip.dst':[34,4],'tcp.srcport':[42,2],'tcp.dstport':[44,2]});
 assert.deepEqual(await ranges(2),{'ipv6.src':[22,16],'ipv6.dst':[38,16],'tcp.srcport':[54,2],'tcp.dstport':[56,2]});
 assert.deepEqual(await ranges(3),{});
 console.log('PASS VLAN + IPv4 options, IPv6 and truncated frame byte ranges');
} finally {await check.close();rmSync(tmp,{recursive:true,force:true});}