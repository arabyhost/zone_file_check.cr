module ZoneFileCheck
  # :nodoc:
  #
  # Turns the text of a zone file into records.
  class Parser
    # Stands for the zone's name when the text does not say it.
    UNKNOWN = "@"
    CLASSES = {"IN", "CH", "HS", "CS"}
    TYPES   = %w[
      A A6 AAAA AFSDB ALIAS AMTRELAY ANAME APL ATMA AVC CAA CDNSKEY CDS CERT CNAME CSYNC DHCID DLV DNAME
      DNSKEY DOA DS DSYNC EID EUI48 EUI64 GPOS HINFO HIP HTTPS IPSECKEY ISDN KEY KX L32 L64 LOC LP MB MG
      MINFO MR MX NAPTR NID NS NSAP NSEC NSEC3 NSEC3PARAM OPENPGPKEY PTR PX RESINFO RKEY RP RRSIG RT SIG
      SMIMEA SOA SPF SRV SSHFP SVCB TA TKEY TLSA TSIG TXT URI WALLET WKS X25 ZONEMD
    ].to_set
    TTL   = /\A(?:[0-9]{1,10}|(?:[0-9]{1,10}[smhdw])+)\z/i
    UNITS = {"s" => 1, "m" => 60, "h" => 3600, "d" => 86_400, "w" => 604_800}

    @text : String
    @origin : String
    @zone : String
    @owner_origin : String
    @owner : Value?
    @ttl : Int64?
    @last_ttl : Int64?

    def initialize(text : String, origin : String?)
      @text = text.scrub.lchop('\uFEFF')
      origin = (origin || "").strip('.').downcase
      @origin = @zone = @owner_origin = origin.empty? ? UNKNOWN : origin
      @records = [] of Record
      @findings = [] of Finding
    end

    def zone : Zone
      each_entry do |tokens, at_edge, comment|
        first = tokens.first
        if at_edge && !first.quoted? && first.text.starts_with?('$')
          instruction(first, tokens[1]?.try(&.text) || "")
        else
          record(tokens, at_edge, comment)
        end
      end
      Zone.new(@zone, @records, @findings)
    end

    private def syntax(line, message) : Nil
      @findings << Finding.new(line, "syntax", message)
    end

    private def seconds(text : String) : Int64
      text.to_i64? || text.downcase.scan(/([0-9]+)([smhdw])/).sum { |match| match[1].to_i64 * UNITS[match[2]] }
    end

    # Yields the tokens of each entry, whether the first stands at the edge of its line, and the comment.
    private def each_entry(& : Array(Value), Bool, String? ->) : Nil
      raw = @text.to_slice
      tokens = [] of Value
      comment = nil
      at_edge = true
      line = 1
      line_start = index = depth = opened = 0
      while index < raw.size
        # Every sign that matters here is ASCII, so a byte is as good as a character
        case char = raw[index].unsafe_chr
        when '\n'
          line += 1
          line_start = index += 1
          next if depth > 0

          yield tokens, at_edge, comment unless tokens.empty?
          tokens = [] of Value
          comment = nil
        when ' ', '\t', '\r', '\v', '\f'
          index += 1
        when ';'
          ending = @text.byte_index('\n'.ord, index) || raw.size
          comment ||= @text.byte_slice(index, ending - index).chomp('\r') unless tokens.empty?
          index = ending
        when '('
          opened = line if depth == 0
          depth += 1
          index += 1
        when ')'
          depth == 0 ? syntax(line, "This bracket closes nothing. Remove it.") : (depth -= 1)
          index += 1
        else
          at_edge = index == line_start if tokens.empty?
          quoted = char == '"'
          index += 1 if quoted
          start = index
          while index < raw.size && !ends_token?(raw[index].unsafe_chr, quoted)
            # A backslash takes the next character with it
            index += raw[index] == '\\'.ord && index + 1 < raw.size && raw[index + 1] != '\n'.ord ? 2 : 1
          end
          tokens << Value.new(@text.byte_slice(start, index - start).chomp('\r'), line, quoted)
          if quoted && raw[index]? == '"'.ord
            index += 1
          elsif quoted
            syntax(line, "The closing quotation mark is missing. Add it.")
          end
        end
      end
      syntax(opened, "This bracket is never closed, so the rest of the file is read as one record. Close it with “)”.") if depth > 0
      yield tokens, at_edge, comment unless tokens.empty?
    end

    private def ends_token?(char, quoted) : Bool
      return char.in?('"', '\n') if quoted

      char.in?(' ', '\t', '\r', '\n', ';', '(', ')', '"')
    end

    private def instruction(token : Value, value : String) : Nil
      case token.text.upcase
      when "$ORIGIN"
        return syntax(token.line, "The name after $ORIGIN is missing.") if value.empty?

        @origin = ZoneFileCheck.absolute(value, @origin)
        @zone = @origin if @zone == UNKNOWN
      when "$TTL"
        return syntax(token.line, "Write a time after $TTL, such as 3600 or 1h.") unless value.matches?(TTL)

        @ttl = seconds(value)
      when "$INCLUDE", "$GENERATE"
        # Allowed, but what they bring in is not in this text
      else
        syntax(token.line, "“#{token.text}” is not an instruction. There are $ORIGIN, $TTL, $INCLUDE and $GENERATE.")
      end
    end

    private def record(tokens, at_edge, comment) : Nil
      line = tokens.first.line
      if at_edge
        @owner = tokens.first
        @owner_origin = @origin
      end
      owner = @owner
      return syntax(line, "The line begins with a space, so it belongs to the name above it, and there is none.") unless owner

      type, ttl, values = head(tokens, at_edge) || return
      # A transfer from dig has no $ORIGIN: there the SOA record names the zone
      if type == "SOA" && @origin == UNKNOWN && owner.text.ends_with?('.')
        @origin = @zone = @owner_origin = ZoneFileCheck.absolute(owner.text, "")
      end
      @last_ttl = ttl || @ttl || @last_ttl
      return syntax(line, "Nothing follows the record type #{type}.") if values.empty?

      @records << Record.new(type, @last_ttl, line, values, owner, @origin, @owner_origin, comment)
    end

    # The type, the lifetime and the values. TTL and class can come in either order.
    private def head(tokens, at_edge) : {String, Int64?, Array(Value)}?
      ttl = nil
      tokens.each_with_index do |token, index|
        next if index == 0 && at_edge

        word = token.text.upcase
        return {word, ttl, tokens[index + 1..]} if TYPES.includes?(word) || word.matches?(/\ATYPE[0-9]+\z/)

        if ttl.nil? && token.text.matches?(TTL)
          ttl = seconds(token.text)
        elsif !CLASSES.includes?(word)
          hint = " The line begins with a space: remove it if this is a name." if index == 0
          syntax(token.line, "“#{token.text}” is not a record type.#{hint}")
          return
        end
      end
      syntax(tokens.last.line, "The record type is missing.")
      nil
    end
  end
end
