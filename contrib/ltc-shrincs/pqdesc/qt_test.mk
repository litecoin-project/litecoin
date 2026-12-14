# Additional target for a build configured with --enable-regtest-pq and Qt.
pq-gui-test$(EXEEXT): pq-gui-driver.o $(qt_litecoin_qt_OBJECTS) $(qt_litecoin_qt_DEPENDENCIES)
	$(AM_V_CXXLD)$(qt_litecoin_qt_LINK) pq-gui-driver.o $(qt_litecoin_qt_OBJECTS) $(qt_litecoin_qt_LDADD) $(LIBS)

pq-gui-driver.o: $(top_srcdir)/contrib/ltc-shrincs/pqdesc/qt_driver.cpp
	$(AM_V_CXX)$(CXX) $(DEFS) $(DEFAULT_INCLUDES) $(INCLUDES) $(qt_libbitcoinqt_a_CPPFLAGS) $(CPPFLAGS) $(qt_libbitcoinqt_a_CXXFLAGS) $(CXXFLAGS) -c -o $@ $<
