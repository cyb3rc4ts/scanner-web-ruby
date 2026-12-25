#!/usr/bin/env ruby
# frozen_string_literal: true
# Mini scanner web. À utiliser uniquement sur des cibles autorisées.
require 'net/http'
require 'uri'
require 'cgi'
require 'optparse'
require 'json'
require 'securerandom'

SQL_ERRORS = /SQL syntax|mysql_fetch|SQLite3?::|SQLSTATE|PG::SyntaxError|ORA-\d{5}|unclosed quotation mark/i
REDIRECT_PARAMS = /\A(url|next|redirect|return|goto|dest|continue)/i
SKIP = /logout|signout|log-out|deconnexion|d%C3%A9connexion|delete|remove|destroy|supprimer/i
CSRF_FIELD = /csrf|xsrf|token|authenticity/i

Target = Struct.new(:method, :uri, :params)

class Scanner
  def initialize(start, opts)
    @start = URI(start)
    @start.path = '/' if @start.path.empty?
    @opts = opts
    @findings = []
    @targets = {}
  end

  attr_reader :findings

  def request(method, uri, params = nil)
    sleep @opts[:delay]
    req = (method == 'POST' ? Net::HTTP::Post : Net::HTTP::Get).new(uri)
    req['User-Agent'] = 'MiniScanner/2.0'
    req['Cookie'] = @opts[:cookie] if @opts[:cookie]
    req.set_form_data(params) if method == 'POST'
    Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == 'https',
                    open_timeout: 5, read_timeout: 8) { _1.request(req) }
  rescue StandardError => e
    warn "  ! #{uri} : #{e.message}"
    nil
  end

  def text(res) = res.body.to_s.dup.force_encoding('UTF-8').scrub
  def html?(res) = res['content-type'].to_s.include?('html')

  # Résout un lien ; nil s'il est invalide, hors périmètre ou dangereux.
  def resolve(base, link)
    link = CGI.unescapeHTML(link.to_s.strip).gsub(/[^\x21-\x7E]/) { URI.encode_www_form_component(_1) }
    u = URI.join(base, link)
    return unless [u.scheme, u.host, u.port] == [@start.scheme, @start.host, @start.port]
    return if u.to_s =~ SKIP
    u.fragment = nil
    u
  rescue URI::Error, ArgumentError
    nil
  end

  def attr(tag, name)
    m = tag.match(/(?<![-\w])#{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i)
    m && CGI.unescapeHTML(m.captures.compact.first)
  end

  def add_target(method, uri, params)
    return if params.empty?
    @targets[[method, uri.path, params.map(&:first).sort]] ||= Target.new(method, uri, params)
  end

  def query_params(uri)
    URI.decode_www_form(uri.query.to_s)
  rescue ArgumentError
    []
  end

  def parse_forms(page, html)
    links = []
    html.scan(/<form\b([^>]*)>(.*?)<\/form>/im) do |attrs, body|
      action = attr(attrs, 'action').to_s
      uri = resolve(page, action.empty? ? page.to_s : action) or next
      fields = body.scan(/<(?:input|textarea|select)\b[^>]*>/i).filter_map do |tag|
        name = attr(tag, 'name') or next
        value = attr(tag, 'value').to_s
        [name, value.empty? ? 'test' : value] # conserve les champs cachés (jetons)
      end
      if attr(attrs, 'method').to_s.casecmp?('post')
        if fields.none? { |n, _| n =~ CSRF_FIELD }
          report('Faible', 'Formulaire POST sans jeton CSRF visible', uri, nil, 'POST')
        end
        add_target('POST', uri, fields) if @opts[:post]
      else
        uri = uri.dup
        uri.query = URI.encode_www_form(fields) # un formulaire GET remplace la query
        links << uri
      end
    end
    links
  end

  def crawl
    queue, seen, count = [@start], {}, 0
    while count < @opts[:max] && (uri = queue.shift)
      key = [uri.path, query_params(uri).map(&:first).sort]
      next if seen[key]
      seen[key] = true
      res = request('GET', uri) or next
      count += 1
      add_target('GET', uri, query_params(uri))
      check_cookies(uri, res)
      queue << resolve(uri, res['location']) if res['location']
      if html?(res)
        check_headers(uri, res) unless @headers_done
        html = text(res).gsub(/<!--.*?-->/m, '')
        html.scan(/<(?:a|area|iframe)\b[^>]*>/i) do |tag|
          link = attr(tag, 'href') || attr(tag, 'src')
          queue << resolve(uri, link) if link
        end
        queue.concat(parse_forms(uri, html))
      end
      queue.compact!
    end
    count
  end

  def check_headers(uri, res)
    @headers_done = true
    wanted = %w[content-security-policy x-content-type-options referrer-policy]
    wanted << 'strict-transport-security' if uri.scheme == 'https'
    wanted << 'x-frame-options' unless res['content-security-policy'].to_s.include?('frame-ancestors')
    wanted.reject { res[_1] }.each { report('Info', "En-tête absent : #{_1}", uri) }
  end

  def check_cookies(uri, res)
    Array(res.get_fields('set-cookie')).each do |cookie|
      name = cookie.split('=', 2).first
      flags = cookie.split(';').drop(1).map { _1.strip.split('=').first.to_s.downcase }
      needed = %w[HttpOnly SameSite]
      needed << 'Secure' if uri.scheme == 'https'
      missing = needed.reject { flags.include?(_1.downcase) }
      report('Faible', "Cookie sans #{missing.join(', ')}", uri, name) if missing.any?
    end
  end

  def inject(target, index, value)
    params = target.params.map(&:dup)
    params[index][1] = value
    uri = target.uri.dup
    uri.query = URI.encode_www_form(params) if target.method == 'GET'
    [uri, request(target.method, uri, params)]
  end

  def report(severity, type, uri, param = nil, method = 'GET')
    return if @findings.any? { _1[:type] == type && _1[:parametre] == param && URI(_1[:url]).path == uri.path }
    @findings << { severite: severity, type: type, methode: method, url: uri.to_s, parametre: param }
    puts "[#{severity}] #{type}#{" (#{param})" if param} : #{method} #{uri}"
  end

  def test(target)
    base = request(target.method, target.uri, target.params) or return
    original = text(base)
    target.params.each_with_index do |(name, value), i|
      next if name =~ CSRF_FIELD

      marker = "x#{SecureRandom.hex(4)}"
      url, res = inject(target, i, %("'><#{marker}>))
      if res && html?(res) && text(res).include?("<#{marker}>")
        report('Élevée', 'XSS réfléchie probable', url, name, target.method)
      end

      url, res = inject(target, i, "#{value}'")
      if res && text(res) =~ SQL_ERRORS && original !~ SQL_ERRORS
        report('Élevée', 'Injection SQL probable', url, name, target.method)
      end

      next unless name =~ REDIRECT_PARAMS
      url, res = inject(target, i, 'https://example.com/')
      if res && res['location'].to_s.match?(%r{\A(https?:)?//example\.com([/?#]|\z)})
        report('Moyenne', 'Redirection ouverte', url, name, target.method)
      end
    end
  end

  def run
    count = crawl
    abort 'Aucune page accessible : vérifie l’URL et que la cible est lancée.' if count.zero?
    puts "#{count} page(s) explorée(s), #{@targets.size} point(s) d'entrée testé(s)"
    @targets.each_value { test(_1) }
  end
end

def html_report(target, findings)
  h = ->(v) { CGI.escapeHTML(v.to_s) } # évite une XSS dans le rapport lui-même
  order = { 'Élevée' => 0, 'Moyenne' => 1, 'Faible' => 2, 'Info' => 3 }
  rows = findings.sort_by { order[_1[:severite]] }.map do |f|
    "<tr>#{f.values_at(:severite, :type, :methode, :parametre, :url).map { "<td>#{h[_1]}</td>" }.join}</tr>"
  end
  <<~HTML
    <!doctype html><meta charset="utf-8"><title>Rapport MiniScanner</title>
    <style>body{font-family:sans-serif;margin:2em}table{border-collapse:collapse}td,th{border:1px solid #999;padding:6px;word-break:break-all}</style>
    <h1>Rapport : #{h[target]}</h1><p>#{findings.size} résultat(s), à vérifier manuellement.</p>
    <table><tr><th>Sévérité<th>Type<th>Méthode<th>Paramètre<th>URL</tr>#{rows.join}</table>
  HTML
end

opts = { max: 50, delay: 0.1 }
parser = OptionParser.new do |o|
  o.banner = 'Usage : ruby scanner.rb URL [options]'
  o.on('--max N', Integer, 'Pages maximum (50)') { opts[:max] = _1 }
  o.on('--delai S', Float, 'Pause entre requêtes (0.1)') { opts[:delay] = [_1, 0].max }
  o.on('--cookie C', 'Cookie de session, ex. "PHPSESSID=abc"') { opts[:cookie] = _1 }
  o.on('--post', 'Tester les formulaires POST (modifie des données !)') { opts[:post] = true }
  o.on('--json FICHIER', 'Rapport JSON') { opts[:json] = _1 }
  o.on('--html FICHIER', 'Rapport HTML') { opts[:html] = _1 }
  o.on('--autorise', "J'ai l'autorisation de tester cette cible") { opts[:ok] = true }
end

begin
  parser.parse!
  start = URI(ARGV[0].to_s)
  abort parser.to_s unless start.is_a?(URI::HTTP) && start.host
rescue OptionParser::ParseError, URI::Error => e
  abort "#{e.message}\n#{parser}"
end
local = %w[localhost 127.0.0.1 [::1]].include?(start.host)
abort 'Cible distante : ajoute --autorise si tu as la permission de la tester.' unless local || opts[:ok]

scanner = Scanner.new(ARGV[0], opts)
begin
  scanner.run
rescue Interrupt
  puts "\nInterrompu : rapport partiel."
end
puts "#{scanner.findings.size} résultat(s)"
File.write(opts[:json], JSON.pretty_generate(scanner.findings)) if opts[:json]
File.write(opts[:html], html_report(ARGV[0], scanner.findings)) if opts[:html]
