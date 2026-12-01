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
ngx = {ctx={cube_decision={audit_level='none'}}, req={get_headers=function() error('credential header read') end}, resp={get_headers=function() error('cookie header read') end}, log=function() error('sensitive debug log') end}
local debug_dump = require('debug_dump')
debug_dump.dump_request('https')
debug_dump.dump_response_headers()
os.getenv = getenv
print('no-audit policy suppresses enabled debug header dumps')
