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
 const match=await value('filter_frames',{filter:'tcp && (http || frame.number == 8)'});assert.deepEqual(match.frames,[6,7,8]);
 for(const args of [{number:0},{number:9},{number:1.5},{number:6,path:'forbidden'},{path:'no'}])assert.ok((await call('frame_evidence',args)).isError);
 assert.ok((await call('capture_summary',{path:'forbidden'})).isError);
 assert.ok((await call('filter_frames',{filter:'tcp && ('})).isError);
 assert.doesNotMatch(JSON.stringify([info,frame,match]),/192\.0|lab.example|GET |HTTP\/1/);
 console.log('PASS SDK handshake, metadata, typed filters, frame ranges, argument rejection and privacy');
} finally {await client.close();}
