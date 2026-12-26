module ZoneFileCheck
  # One mistake in a zone file.
  struct Finding
    # The line in the file, counted from 1.
    getter line : Int32

    # A short code such as `missing-dot`. The README lists all of them.
    getter code : String

    # What is wrong and what to change.
    getter message : String

    # :nodoc:
    def initialize(@line, @code, @message)
    end

    # Writes the finding as one line: `line 7: missing-dot: ...`
    def to_s(io : IO) : Nil
      io << "line " << line << ": " << code << ": " << message
    end
  end

  # One value of a record as it stands in the file.
  struct Value
    # Without the quotation marks around it.
    getter text : String
    getter line : Int32
    getter? quoted : Bool

    # :nodoc:
    def initialize(@text, @line, @quoted)
    end

    # The bytes that DNS holds: `\.` in the file is a dot, and `\065` is an A.
    def bytes : Bytes
      raw = text.to_slice
      out = IO::Memory.new(raw.size)
      index = 0
      while index < raw.size
        if raw[index] != '\\'.ord || index + 1 == raw.size
          out.write_byte raw[index]
          index += 1
        elsif index + 3 < raw.size && raw[index + 1, 3].all?(&.unsafe_chr.ascii_number?)
          out.write_byte String.new(raw[index + 1, 3]).to_i.to_u8!
          index += 4
        else
          out.write_byte raw[index + 1]
          index += 2
        end
      end
      out.to_slice
    end
  end

  # One record of a zone.
  struct Record
    # The full name in small letters, without the dot at the end.
    getter name : String

    # The type, such as `MX`.
    getter type : String

    # The lifetime in seconds, `nil` when the file does not say it.
    getter ttl : Int64?

    # Where the record begins.
    getter line : Int32

    # What follows the type.
    getter values : Array(Value)

    # The name as it stands in the file, which can be on a line above.
    getter owner : Value

    # What the names in the data belong to.
    getter origin : String

    # What the owner belongs to: `$ORIGIN` can come between the two.
    getter owner_origin : String

    # The first comment inside or after the record.
    getter comment : String?

    # :nodoc:
    def initialize(@type, @ttl, @line, @values, @owner, @origin, @owner_origin, @comment)
      @name = ZoneFileCheck.absolute(@owner.text, @owner_origin)
    end

    # The values as they stand in the file, without quotation marks.
    def data : Array(String)
      values.map(&.text)
    end

    # The text of a TXT record as DNS joins it.
    def text : String
      String.build { |io| values.each { |value| io.write value.bytes } }.scrub
    end

    # The full name that a CNAME, MX, NS, SRV, PTR or SOA record points to.
    def target : String?
      place = ZoneFileCheck.name_places(type).first?
      value = place && values[place]?
      ZoneFileCheck.absolute(value.text, origin) if value
    end
  end

  # What was read from a file.
  struct Zone
    # The zone's name, or `@` when neither the file nor the caller says it.
    getter origin : String
    getter records : Array(Record)

    # The places that could not be read, all with the code `syntax`.
    getter findings : Array(Finding)

    # :nodoc:
    def initialize(@origin, @records, @findings)
    end
  end
end
