#!/usr/bin/env ruby
# frozen_string_literal: true
#
# Client RPC minimal pour Metasploit (msfrpcd), sans dépendance externe.
# Il n'exécute QUE des modules "auxiliary" (scanners/détection) : les
# modules "exploit" sont refusés par construction, ce script sert à
# orchestrer des sondes de reconnaissance, pas à lancer des charges utiles.
#
# Démarrer msfrpcd au préalable (sur ta propre machine) :
#   msfrpcd -U msf -P un_mot_de_passe -a 127.0.0.1 -p 55553 -S   (-S = pas de SSL, pratique en local)
#
require 'net/http'
require 'uri'

# -- MessagePack minimal (assez pour parler à msfrpcd : nil/bool/int/
#    float/chaînes/binaire/tableaux/tables) -----------------------------
module MiniMsgPack
  module_function

  def pack(obj)
    case obj
    when nil then "\xC0".b
    when false then "\xC2".b
    when true then "\xC3".b
    when Integer then pack_int(obj)
    when Float then "\xCB".b + [obj].pack('G')
    when String then pack_str(obj)
    when Symbol then pack_str(obj.to_s)
    when Array then pack_array(obj)
    when Hash then pack_map(obj)
    else raise TypeError, "type non supporté : #{obj.class}"
    end
  end

  def pack_int(n)
    return [n].pack('C') if n >= 0 && n <= 0x7f
    return [0xe0 | (n + 32)].pack('C') if n < 0 && n >= -32
    return "\xCC".b + [n].pack('C') if n >= 0 && n <= 0xff
    return "\xCD".b + [n].pack('n') if n >= 0 && n <= 0xffff
    return "\xCE".b + [n].pack('N') if n >= 0 && n <= 0xffffffff
    return "\xCF".b + [n].pack('Q>') if n >= 0
    return "\xD0".b + [n].pack('c') if n >= -0x80
    return "\xD1".b + [n].pack('s>') if n >= -0x8000
    return "\xD2".b + [n].pack('l>') if n >= -0x80000000
    "\xD3".b + [n].pack('q>')
  end

  # Volontairement limité aux tailles 0-31 (fixstr) puis 16/32 bits :
  # ces préfixes sont identiques entre l'ancienne et la nouvelle norme
  # MessagePack, ce qui maximise la compatibilité avec msfrpcd.
  def pack_str(s)
    bytes = s.to_s.b
    n = bytes.bytesize
    head = if n <= 31 then [0xa0 | n].pack('C')
           elsif n <= 0xffff then "\xDA".b + [n].pack('n')
           else "\xDB".b + [n].pack('N')
           end
    head + bytes
  end

  def pack_array(a)
    n = a.size
    head = if n <= 15 then [0x90 | n].pack('C')
           elsif n <= 0xffff then "\xDC".b + [n].pack('n')
           else "\xDD".b + [n].pack('N')
           end
    head + a.map { pack(_1) }.join
  end

  def pack_map(h)
    n = h.size
    head = if n <= 15 then [0x80 | n].pack('C')
           elsif n <= 0xffff then "\xDE".b + [n].pack('n')
           else "\xDF".b + [n].pack('N')
           end
    head + h.flat_map { |k, v| [pack(k), pack(v)] }.join
  end

  # Décodage : renvoie [valeur, octets_consommés]
  def unpack(buf, pos = 0)
    b = buf.getbyte(pos)
    case b
    when 0xc0 then [nil, pos + 1]
    when 0xc2 then [false, pos + 1]
    when 0xc3 then [true, pos + 1]
    when 0x00..0x7f then [b, pos + 1]
    when 0xe0..0xff then [b - 256, pos + 1]
    when 0xcc then [buf.getbyte(pos + 1), pos + 2]
    when 0xcd then [buf.byteslice(pos + 1, 2).unpack1('n'), pos + 3]
    when 0xce then [buf.byteslice(pos + 1, 4).unpack1('N'), pos + 5]
    when 0xcf then [buf.byteslice(pos + 1, 8).unpack1('Q>'), pos + 9]
    when 0xd0 then [buf.byteslice(pos + 1, 1).unpack1('c'), pos + 2]
    when 0xd1 then [buf.byteslice(pos + 1, 2).unpack1('s>'), pos + 3]
    when 0xd2 then [buf.byteslice(pos + 1, 4).unpack1('l>'), pos + 5]
    when 0xd3 then [buf.byteslice(pos + 1, 8).unpack1('q>'), pos + 9]
    when 0xcb then [buf.byteslice(pos + 1, 8).unpack1('G'), pos + 9]
    when 0xca then [buf.byteslice(pos + 1, 4).unpack1('g'), pos + 5]
    when 0xa0..0xbf then len = b - 0xa0; [buf.byteslice(pos + 1, len).to_s.dup.force_encoding('UTF-8'), pos + 1 + len]
    when 0xd9 then len = buf.getbyte(pos + 1); [str(buf, pos + 2, len), pos + 2 + len]
    when 0xda then len = buf.byteslice(pos + 1, 2).unpack1('n'); [str(buf, pos + 3, len), pos + 3 + len]
    when 0xdb then len = buf.byteslice(pos + 1, 4).unpack1('N'); [str(buf, pos + 5, len), pos + 5 + len]
    when 0xc4 then len = buf.getbyte(pos + 1); [buf.byteslice(pos + 2, len), pos + 2 + len]
    when 0xc5 then len = buf.byteslice(pos + 1, 2).unpack1('n'); [buf.byteslice(pos + 3, len), pos + 3 + len]
    when 0xc6 then len = buf.byteslice(pos + 1, 4).unpack1('N'); [buf.byteslice(pos + 5, len), pos + 5 + len]
    when 0x90..0x9f then unpack_array(buf, pos + 1, b - 0x90)
    when 0xdc then n = buf.byteslice(pos + 1, 2).unpack1('n'); unpack_array(buf, pos + 3, n)
    when 0xdd then n = buf.byteslice(pos + 1, 4).unpack1('N'); unpack_array(buf, pos + 5, n)
    when 0x80..0x8f then unpack_map(buf, pos + 1, b - 0x80)
    when 0xde then n = buf.byteslice(pos + 1, 2).unpack1('n'); unpack_map(buf, pos + 3, n)
    when 0xdf then n = buf.byteslice(pos + 1, 4).unpack1('N'); unpack_map(buf, pos + 5, n)
    else raise "octet MessagePack non géré : 0x#{b.to_s(16)} à la position #{pos}"
    end
  end

  def str(buf, pos, len)
    s = buf.byteslice(pos, len)
    s.force_encoding('UTF-8').valid_encoding? ? s.force_encoding('UTF-8') : s
  end
  private_class_method :str

  def unpack_array(buf, pos, n)
    out = []
    n.times { v, pos = unpack(buf, pos); out << v }
    [out, pos]
  end
  private_class_method :unpack_array

  def unpack_map(buf, pos, n)
    out = {}
    n.times { k, pos = unpack(buf, pos); v, pos = unpack(buf, pos); out[k] = v }
    [out, pos]
  end
  private_class_method :unpack_map
end

class MsfRpcError < StandardError; end

class MsfRpcClient
  def initialize(host: '127.0.0.1', port: 55553, ssl: true, timeout: 20)
    @uri = URI("http#{'s' if ssl}://#{host}:#{port}/api/")
    @timeout = timeout
    @token = nil
  end

  def login(user, pass)
    res = call('auth.login', user, pass)
    raise MsfRpcError, "échec d'authentification : #{res['result']}" unless res['result'] == 'success'
    @token = res['token']
    true
  end

  def logout
    call('auth.logout', @token) if @token
    @token = nil
  end

  # Appel RPC brut. Préfixe automatiquement le jeton de session une fois connecté.
  def call(method, *params)
    args = @token && method != 'auth.login' ? [@token, *params] : params
    body = MiniMsgPack.pack([method, *args])
    http = Net::HTTP.new(@uri.host, @uri.port)
    http.use_ssl = @uri.scheme == 'https'
    http.verify_mode = OpenSSL::VERIFY_NONE if http.use_ssl? # instance locale, certificat auto-signé
    http.open_timeout = http.read_timeout = @timeout
    req = Net::HTTP::Post.new(@uri)
    req['Content-Type'] = 'binary/message-pack'
    req.body = body
    res = http.request(req)
    raise MsfRpcError, "HTTP #{res.code}" unless res.code == '200'
    value, = MiniMsgPack.unpack(res.body.b, 0)
    value
  end

  def auxiliary_modules
    call('module.auxiliary')['modules']
  end

  def module_options(name)
    call('module.options', 'auxiliary', name)
  end

  # Lance un module auxiliary (scanner/détection) via une console RPC et
  # renvoie sa sortie texte. Refuse explicitement tout ce qui n'est pas
  # "auxiliary/..." : ce client ne sert pas à lancer des exploits.
  def run_auxiliary(name, options = {}, timeout: 45)
    name = name.to_s.sub(%r{\Aauxiliary/}, '')
    raise ArgumentError, 'nom de module invalide' unless name =~ %r{\A[\w/-]+\z}
    raise ArgumentError, 'ce client ne lance que des modules auxiliary (scanners)' if name.include?('exploit')

    console = call('console.create')
    id = console['id']
    begin
      write(id, "use auxiliary/#{name}")
      options.each { |k, v| write(id, "set #{k} #{v}") }
      call('console.write', id, "run\n") # pas de drain ici : la sortie est lue par read_until_idle
      read_until_idle(id, timeout)
    ensure
      call('console.destroy', id)
    end
  end

  private

  # Écrit une commande courte ("use", "set") et absorbe son écho, sans
  # jamais bloquer plus de quelques secondes même si la sortie ne se
  # tarit pas (modules verbeux, latence du conteneur, etc.).
  def write(id, line)
    call('console.write', id, "#{line}\n")
    sleep 0.2
    drain(id, 3)
  end

  def drain(id, timeout)
    deadline = Time.now + timeout
    loop do
      r = call('console.read', id)
      break if r['data'].to_s.empty? || Time.now > deadline
      sleep 0.1
    end
  end

  def read_until_idle(id, timeout)
    out = +''
    deadline = Time.now + timeout
    idle_reads = 0
    loop do
      r = call('console.read', id)
      out << r['data'].to_s
      if !r['busy'] && r['data'].to_s.empty?
        idle_reads += 1
        break if idle_reads >= 2 # deux lectures vides de suite = terminé
      else
        idle_reads = 0
      end
      break if Time.now > deadline
      sleep 0.3
    end
    out
  end
end

if __FILE__ == $PROGRAM_NAME
  require 'optparse'
  opts = { host: '127.0.0.1', port: 55553, ssl: true }
  OptionParser.new do |o|
    o.banner = 'Usage : ruby msf_integration.rb --user U --pass P [--host H] [--port P] [--nossl] [--run MODULE --set RHOSTS=... --set RPORT=...]'
    o.on('--host H') { opts[:host] = _1 }
    o.on('--port P', Integer) { opts[:port] = _1 }
    o.on('--nossl') { opts[:ssl] = false }
    o.on('--user U') { opts[:user] = _1 }
    o.on('--pass P') { opts[:pass] = _1 }
    o.on('--run MODULE', 'ex. scanner/http/http_version') { opts[:run] = _1 }
    o.on('--set KV', 'RHOSTS=cible (répétable)') { (opts[:set] ||= []) << _1 }
  end.parse!
  abort 'Indique --user et --pass (ceux de msfrpcd).' unless opts[:user] && opts[:pass]

  client = MsfRpcClient.new(host: opts[:host], port: opts[:port], ssl: opts[:ssl])
  client.login(opts[:user], opts[:pass])
  puts "Connecté à msfrpcd (#{opts[:host]}:#{opts[:port]})"

  if opts[:run]
    kv = (opts[:set] || []).to_h { |p| p.split('=', 2) }
    puts "--- auxiliary/#{opts[:run]} ---"
    puts client.run_auxiliary(opts[:run], kv)
  else
    mods = client.auxiliary_modules
    puts "#{mods.size} modules auxiliary disponibles, par ex. :"
    puts mods.grep(%r{\Ascanner/}).first(10).map { "  auxiliary/#{_1}" }
  end
  client.logout
end
