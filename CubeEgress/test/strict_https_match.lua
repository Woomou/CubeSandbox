package.path = 'CubeEgress/lua/?.lua;' .. package.path
package.loaded.policy = {}
local match = require('access_phase')._rule_matches
local rule={sni='tools.service.re8ch.com',host='tools.service.re8ch.com',scheme='https',port=443}
local function context() return {sni='tools.service.re8ch.com',host='tools.service.re8ch.com',scheme='https',dst_port=443,dst_ip='104.21.1.2'} end
assert(match(rule,context()))
for _,port in ipairs({80,8443,9443}) do local c=context();c.dst_port=port;assert(not match(rule,c)) end
for _,ip in ipairs({'10.0.0.1','127.0.0.1','169.254.169.254','172.16.1.2','192.168.1.1','100.64.1.1','198.18.0.1','0.0.0.0','::1'}) do local c=context();c.dst_ip=ip;assert(not match(rule,c)) end
for _,host in ipairs({'example.com','tools.service.re8ch.com.evil.test','evil.tools.service.re8ch.com'}) do local c=context();c.sni=host;c.host=host;assert(not match(rule,c)) end
local c=context();c.scheme='http';assert(not match(rule,c))
print('strict HTTPS host, port and private-address negative probes passed')

-- Even an accidental debug switch must not print bearer/cookie headers.
local getenv = os.getenv
os.getenv = function(name) if name == 'CUBE_EGRESS_DEBUG_DUMP' then return '1' end return getenv(name) end
local header_reads, logged = 0, ''
ngx = {ctx={cube_decision={audit_level='none'}}, req={get_headers=function() header_reads=header_reads+1;return {Authorization='SENTINEL_AUTH_MUST_NOT_LOG'} end}, resp={get_headers=function() header_reads=header_reads+1;return {['Set-Cookie']='SENTINEL_COOKIE_MUST_NOT_LOG'} end}, log=function(...) for _,v in ipairs({...}) do logged=logged..tostring(v) end end}
local debug_dump = require('debug_dump')
debug_dump.dump_request('https')
debug_dump.dump_response_headers()
assert(header_reads == 0, 'sensitive headers accessed before suppression')
assert(not logged:find('SENTINEL_AUTH_MUST_NOT_LOG',1,true))
assert(not logged:find('SENTINEL_COOKIE_MUST_NOT_LOG',1,true))
assert(logged == '', 'no-audit session emitted debug output')
os.getenv = getenv
print('no-audit policy suppresses enabled debug header dumps')

local jmap_rule={sni='id.re8ch.com',host='id.re8ch.com',scheme='https',port=443}
local function jmap_context() return {sni='id.re8ch.com',host='id.re8ch.com',scheme='https',dst_port=443,dst_ip='104.21.1.2'} end
assert(match(jmap_rule,jmap_context()))
for _,port in ipairs({25,80,465,587,993,8443}) do local c=jmap_context();c.dst_port=port;assert(not match(jmap_rule,c)) end
for _,host in ipairs({'example.com','mail.re8ch.com','id.re8ch.com.evil.test','evil.id.re8ch.com'}) do local c=jmap_context();c.sni=host;c.host=host;assert(not match(jmap_rule,c)) end
local c=jmap_context();c.host='tools.service.re8ch.com';assert(not match(jmap_rule,c))
local c=jmap_context();c.dst_ip='10.0.0.1';assert(not match(jmap_rule,c))
print('exact Stalwart JMAP HTTPS and denied SMTP/other-host probes passed')
