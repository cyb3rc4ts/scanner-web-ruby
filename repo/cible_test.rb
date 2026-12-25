# Application VOLONTAIREMENT vulnérable, limitée à 127.0.0.1, pour tester le scanner.
require 'socket'
require 'uri'

server = TCPServer.new('127.0.0.1', 4567)
puts 'Cible de test : http://127.0.0.1:4567'
loop do
  client = server.accept
  begin
    verb, target = client.gets.to_s.split
    length = 0
    while (line = client.gets) && line != "\r\n"
      length = line.split(':', 2).last.to_i if line.downcase.start_with?('content-length:')
    end
    path, query = target.to_s.split('?', 2)
    data = verb == 'POST' ? client.read(length) : query
    p = URI.decode_www_form(data.to_s).to_h
    status, extra = '200 OK', ''
    body = case path
           when '/'
             extra = "Set-Cookie: session=demo\r\n"
             '<a href="/recherche?q=a">R</a> <a href="/article?id=1">A</a> <a href="/aller?url=/">G</a>' \
             '<form method="post" action="/avis"><input name="message"></form>'
           when '/recherche' then "Résultats pour #{p['q']}"
           when '/avis' then "Merci : #{p['message']}"
           when '/article' then p['id'].to_s.include?("'") ? 'You have an error in your SQL syntax' : 'Article'
           when '/aller'
             status, extra = '302 Found', "Location: #{p['url'].to_s.delete("\r\n")}\r\n"
             ''
           else 'Rien'
           end
    client.print "HTTP/1.1 #{status}\r\nContent-Type: text/html; charset=utf-8\r\n#{extra}" \
                 "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}"
  rescue StandardError => e
    warn e.message
  ensure
    client.close
  end
end
